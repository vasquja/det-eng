# Detections

Sigma rules for the behavioral atomics, plus the pieces that prove each rule
fires on its paired atomic.

> **Source of truth:** each rule here should trace back to a detection
> strategy in a Technique Research Report under [`../research/`](../research/README.md).
> A rule keys on an invariant chokepoint when one exists (one rule, many
> procedures); it falls back to a per-procedure rule only where no chokepoint
> covers the procedure. See the worked example:
> [`research/trr9001/lin`](../research/trr9001/lin/README.md).

## How a rule earns its place

Firing on its own attack emulation is not enough. A rule can do that and still
be noisy on normal activity, or have tests so easy that they prove nothing.
So every rule must pass four kinds of check:

1. **It fires on the attack.** The validators run the technique's emulation
   (on a real auditd VM, a live `kind` cluster, or recorded cloud audit logs)
   and check that the rule matches the telemetry it produced. A rule whose
   telemetry CI cannot collect is compiled and proven on its offline positive
   case instead, under a human-approved waiver.
2. **Its tests are hard to fake.** Next to most rules is a test file
   (`<rule>.cases.jsonl`) with **near-miss** examples: events that look almost
   exactly like the attack but are wrong in one key detail. A cloud rule without
   one takes its negatives from its hard benign fixture. A checker proves
   each near-miss really is one detail away from firing the rule, and fails a
   rule whose tests are trivial, or that only works because it matches the
   emulation's own file or process names. See
   [Rule test cases and the sufficiency gate](#rule-test-cases-and-the-sufficiency-gate).
3. **It stays quiet on ordinary activity.** Every rule that a benign slice can
   read is run over a library of realistic normal activity (admin work, CI jobs,
   Kubernetes controllers, cloud console use) and gets a hit **budget**; a rule
   that no slice reads has an `unscored` budget, with its reason, in its
   proof sidecar (`proof/`). Going over the budget fails CI,
   and the scores are saved, so any change in a rule's noise shows up in review.
   See [The benign corpus](#the-benign-corpus-false-positive-scores).
4. **Its failures explain themselves.** When a check fails, it names the
   event, the field, the value it saw and what the rule wanted, so the fix
   starts from evidence. See [Explained failures](#explained-failures).

CI also compares each pull request with `main`, so tests cannot be quietly
deleted or weakened, and a rule cannot quietly get noisier.

When these checks were first run against the existing rules, they found
problems the old tests had missed: attack variants a rule misses, and routine
activity a rule fires on. Each one is recorded, with its evidence and the
proposed fix, in [`RULE_DEFECTS.md`](RULE_DEFECTS.md) until the rule is fixed.

## The three layers

1. **Atomic** (`atomics/<TECH>/`) — the stimulus. It emits the syscall
   pattern of an exploit or abuse primitive, then stops before any harm.
2. **Audit rules** (`audit/atomic.rules`) — make the telemetry exist. On a
   default auditd install the relevant syscalls are not logged, so a Sigma
   rule has nothing to match. Load this file first.
3. **Sigma rule** (`sigma/<TECH>/`) — what to look for in the audit events.

The atomic does not, by itself, prove the Sigma rule works. Layer 2 makes the
behavior visible; the validator below checks that layer 3 matches it.

## Validate (atomic -> telemetry -> rule fires)

The validator runs each atomic, turns the resulting audit records into events,
and runs the paired Sigma rule over them **with a real Sigma backend**: pySigma
compiles the rule (plain or correlation) to SQL with its SQLite backend, and
the validator executes that query (see `sigma_eval.py`). It does not
re-implement Sigma matching by hand.

```
pip install -r detections/requirements.txt   # pySigma + SQLite backend, PyYAML

# Real validation + controls — needs root and a running auditd:
sudo python3 detections/validate_detections.py

# Compile the rules (pySigma) and the atomics only — no auditd needed:
python3 detections/validate_detections.py --dry-run
```

Without root or auditd the script SKIPS (exit 0), unless `--require-audit` is
given (CI passes it, so a broken audit setup fails instead of passing). It
needs `gcc` always, and `auditctl` and `ausyscall` for a real run.

The validator does not start auditd: it loads its rules into an auditd that runs.
If you start auditd by hand immediately before the validator, read the note on
auditd 4 in [Manual run](#manual-run) first.

### What a PASS means

A case passes only if all three hold:

1. **The rule matches, in the query of a real Sigma backend.** The backend
   evaluates the full condition, including the `not <allowlist>` filters and
   correlation windows. It is one backend on one form of the records:
   [`SEMANTICS.md`](SEMANTICS.md) says what it decides, and where the Sigma
   specification or another store decides in another way.
2. **The match came from the atomic.** Every event behind the hit belongs to
   the atomic's process tree, so nothing else running in the window (the
   validator itself included) can satisfy the rule.
3. **The syscalls succeeded** (`success=yes`). A syscall the kernel rejected is
   an attempt, not an execution of the technique.

A miss is a **SKIP** only when an independent kernel-feature probe, run before
the test, shows the kernel lacks what the technique needs (no AF_ALG or
AF_RXRPC, io_uring disabled, Yama ptrace_scope 3, ...). Every other miss is a
**FAIL** and fails the run.

### Controls: testing the test

After the detections, the validator runs stimuli that must **not** pass. If the
rule fires on one, the check above is unsound and the run fails:

- **No-op baseline** (`controls/noop.c`), evaluated against every rule: a process
  that is not a technique. It makes one audited syscall
  (`socket(AF_UNIX, SOCK_STREAM, 0)`), so that the validator can show that it read
  the records of this process. Its record fires no rule. It declares no item, so
  the validator never counts it as the live negative control of a rule.
- **Mutants** (`controls/*.c`, the `CONTROLS` table of the validator) that keep the
  surface of a technique and break one thing:
  - a wrong argument, in the same call as the atomic: `SOCK_STREAM` against the
    raw-socket rule, `AF_NETLINK` against the AF_RXRPC rule and against the AF_XDP
    rule, `PTRACE_ATTACH` against the `PTRACE_TRACEME` rule, an `AF_UNIX` socket
    and a splice against the CopyFail correlation, and the two `unshare` calls
    and a `NETLINK_ROUTE` socket against the DirtyFrag xfrm correlation;
  - the two halves of a correlation in different pids: a pipe created in one
    process and spliced into by a forked child, `memfd_create` and `fexecve` in
    different processes;
  - a call that the kernel rejects: `bpf(BPF_PROG_LOAD)` with no program,
    `userfaultfd` with flag bits that the kernel rejects, `io_uring_setup` with 0
    entries.
- **Allowlisted names**: each atomic whose rule has a `not <allowlist>` filter
  is re-run under a process name from that allowlist (e.g. `tcpdump`), and the
  filter must suppress it.

A mutant and a re-run are *built* controls: each declares what holds it. That is
one required item of the rule, or the validator's own success gate:

| Declared | Meaning |
|----------|---------|
| `afinet_raw_socket.a1` | one item of a plain rule: a wrong argument |
| `base:<name>/<item>` | one item of one base of a correlation: a wrong argument in the call that would be that base's event |
| `group-by` | both halves of a correlation, in different pids |
| `<allowlist block>.comm` | the allowlist filter (a re-run) |
| `success` | the validator's own success=yes gate, for a call that the kernel rejects |

The validator grades the control's own succeeded syscalls against the rule (see
[Explained failures](#explained-failures)), and the grade must be equal to what
the control declares. So a built control that prints `held` is a **live negative
control**: the rule would fire if the declared item changed. These conditions
fail the run:

- A control whose process tree made no audited syscall at all is **vacuous**: it
  proves nothing about the rule. This holds for the no-op baseline too.
- A built control that is held for another reason than the one it declares is
  **broken**. A control that is `distant` from the rule, or one whose calls the
  kernel rejected, does not test the item it names.
- A built control that cannot be graded (the grader `sigma_explain.py` does not
  load, or it fails on the control) is **broken**: nothing shows that it is held
  as declared. The controls that the success gate holds need no grader.
- A rule of `MANIFEST` for which no control is built (no row of `CONTROLS` and no
  allowlist to re-run) has **no live negative control**. A new rule cannot be
  added without one.
- A row of `CONTROLS` that the validator cannot use: one that does not have its
  five fields, one that declares nothing (an empty list), one whose declared
  items are not a list (a tuple, one text), one for a rule that is not in
  `MANIFEST`, one whose C source does not exist. The validator checks the
  table before it compiles or runs anything, also with `--dry-run`, and ends with
  exit code 1 and a line that names the row.

No verdict reads the exit code or the stderr of a control: the validator reads the
audit records. Beneath the row of a control it prints the exit code (when that is
not 0) and the last stderr line, for the reader.

Two rules read no argument (`userfaultfd_syscall.yml`, `io_uring_setup.yml`), so no
argument value can keep them quiet. Their control is the rule's own syscall with
arguments that the kernel rejects, declared `success`. That control tests the
success gate of the validator, not an item of the rule: the rule's logic matches
the rejected call. No rule of this validator reads `success`, so each rule as
written matches a rejected call too.
[`SEMANTICS.md`](SEMANTICS.md#8-a-system-call-that-the-kernel-rejected) says what a
SIEM does with a rejected call.

When the kernel-feature probe turned every emulation of a rule into a SKIP, the
rule is not proven on that host. Its re-run does not run: a re-run needs an
emulation that passed, and it uses the first one of its rule that did
(`afpacket_raw_socket.yml` has two). Its mutant runs. The mutant is `N/A`, and not
broken, only when both of these hold:

- it is not held as declared;
- the kernel rejected one or more of the audited calls that the mutant made and
  that the rule reads. The validator takes such a mutant to need the missing
  feature too; it does not test why the kernel rejected the call. One rejected
  call is sufficient: a call of the rule that the kernel accepted does not
  change the result.

The models are `ptrace_attach_child.c` on a host where Yama refuses each attach,
and `memfd_fexecve_in_child.c` on a host with `vm.memfd_noexec = 2`. With that
setting a 6.18 kernel accepts the `memfd_create` of the mutant and rejects its
`execveat` (`EACCES`), and the rule reads both syscalls. The row prints the
rejected call.

A mutant of a skipped rule that is not held as declared is broken when the kernel
rejected no such call: it accepted each one, or the mutant made none. The missing
feature does not explain its grade. `rxrpc_netlink_socket.c` and
`afxdp_netlink_socket.c` open only an `AF_NETLINK` socket, which needs no AF_RXRPC
and no AF_XDP. A control on which the rule fires, or one that left no record,
fails the run on every host.

### Event schema the rules assume

One event per auditd `SYSCALL` record: `type`, `syscall` (the **name**),
`success`, `exit`, `a0`..`a3` (raw hex, exactly as auditd logs them), `pid`,
`ppid`, `uid`, `euid`, `auid`, `comm`, `exe`, `timestamp`. The ids are decimal text,
as the kernel sees them from the host (root in a user-namespace-remapped container
shows as its host uid), and an unset `auid` is `4294967295`. Allowlist entries for
tools that always run as root also require `euid` `0`, so code injected into those
tools by an ordinary user still fires; a pipeline that drops `euid` makes those
entries fire on the real tools instead of hiding them. auditd's `ENRICHED` log format carries the
syscall name (`SYSCALL=`); with `RAW` format the validator resolves it with
`ausyscall`. `comm` and `exe` are text: the kernel logs a value that holds a
space, a double quote or a non-printable byte as unquoted uppercase hex
(`comm=417474616368204C697374656E6572`), and the validator decodes it
(`Attach Listener`). Neither raw `audit.log` (`syscall=41`) nor `ausearch -i`
output (`a0=packet`) has this shape as-is, so the log pipeline that feeds these
rules to a SIEM must normalize to it, or add a pySigma field-mapping pipeline.

### Correlation rules

A Sigma condition such as `A and B` is evaluated against **one** event, and an
auditd event records one syscall. So a two-syscall pattern (CopyFail,
DirtyFrag xfrm, DirtyPipe, memfd -> execveat) is written as a Sigma
correlation rule: each file holds a `type: temporal` correlation grouped by
`pid` plus the base rules it references. A backend without correlation support
cannot run these four rules.

### Deliberate pass/fail changes

This validator's verdicts changed in seven places against the base of this work
(`ed8c3b6`), all on purpose. Items 2 to 6, and the no-op part of item 1, are the
changes of roadmap item R2b:

1. **A vacuous control fails the run.** At the base, a control whose process tree
   made no audited syscall counted as held, which is a pass. Now it counts as
   broken, because a control that never reached the audit log tests nothing (for
   example, a mutant that crashes before its first syscall). Since roadmap item
   R2b this holds for the no-op too: before, the no-op was not graded, and it
   made no audited syscall, so its rows could not fail.
2. **A built control that is not held as declared fails the run.** Before, a
   mutant or a re-run that was held for another reason than the one it declares
   printed a warning, and the run passed. One case does not fail: the mutant of a
   rule whose every emulation is a SKIP, when the kernel rejected one or more of
   the calls of the mutant that the rule reads. Its row is `N/A` (see
   [Controls](#controls-testing-the-test)).
3. **A rule with no built control fails the run.** Before, seven rules had only
   the no-op.
4. **A built control that cannot be graded fails the run.** Before, a mutant or a
   re-run counted as held when the grader (`sigma_explain.py`) did not load or
   failed on it. Now nothing shows that such a control is held as declared, so it
   is broken. The no-op, and a control that the success gate holds, need no
   grader.
5. **A bad row of `CONTROLS` fails every mode, before anything runs.** Before, the
   validator ran a row that declares nothing (an empty list), and a row for a rule
   that is not in `MANIFEST`, as it ran a good row. A control that declares
   nothing could print `held`, because an empty list is equal to the grade of a
   control that no item of its rule holds. A row with four fields passed
   `--dry-run` and ended the real mode with a traceback after every atomic had
   run. Now each one ends the run with exit code 1 and a line that names the row,
   also with `--dry-run`. A row whose declared items are not a list (a tuple, one
   text) ends the run in the same way.
6. **The re-run under an allowlisted name uses an emulation that passed.** Before,
   the first emulation of a rule decided: when it did not pass and a later one
   did, the re-run did not run (`N/A`). Now the re-run runs with the first
   emulation that passed, and it must be held as declared. Only
   `afpacket_raw_socket.yml` has two emulations. Both have the same kernel-feature
   probe, so on a real host this changes a verdict only when one of the two
   passes and the other does not.
7. **Hex-encoded `comm` and `exe` are decoded.** At the base, a rule or an
   allowlist saw the hex string for any process name with a space (a JVM thread
   such as `Attach Listener`, a Firefox content process) or for runc's
   `/memfd:runc_cloned:/proc/self/exe (deleted)` image. Now it sees the decoded
   name. A quoted value, and an unquoted value that is not uppercase hex (such as
   `(null)`), are left as they are.

## Rule test cases and the sufficiency gate

The controls above run live, and only for the Linux rules. Rules on every
platform also ship **offline test cases next to them**:
`sigma/<T>/<stem>.cases.jsonl`, one JSON object per line. A cloud rule without a
sidecar takes its verified negatives from the records of its hard benign fixture,
and its rename-test positives from its attack fixture. Each case is a small event
set in the rule's own log shape, with a declared kind:

| kind | expectation |
|------|-------------|
| `positive` | the rule fires (the telemetry its emulation produces) |
| `near-miss` | no match; keeps the technique's surface and breaks exactly one required item, named in `breaks` |
| `filtered` | no match; every selection holds and one `not <filter>` item alone suppresses it |
| `confounder` | no match; a realistic legitimate look-alike (must share the rule's surface) |
| `benign` | no match; anything |

`rule_cases.py` runs the cases through the same pySigma backend as the
validators. It also uses [`sigma_explain.py`](sigma_explain.py) to verify that each
`near-miss` / `filtered` case really is one item away from firing, on the exact item
it declares. An unrelated event cannot pass as a near-miss.

A sidecar line that `rule_cases.py` cannot judge is an `ERROR` line that names the
rule and the line, and the case when the line has a name (a string). The gate judges
the other cases of the file, and fails. Such a line holds bytes that are not UTF-8
(the line names the first such byte and its character in the line); is not JSON, or
not a JSON object; holds JSON that the gate cannot read (nesting too deep for `json`
or for `flatten()`, a number with too many digits); lacks a field, or its name, kind,
events or breaks has the wrong type; holds a lone surrogate (the JSON escape `\ud800`)
in a field outside the events, such as its name, `why` or an atom of `breaks`, which no
line of a gate can print; holds an object with one key two times (`json` keeps only
the last value, so the gate would judge another case than the line shows; the line
names the case only when the object is in its events); or one event table cannot hold
the events of its case. All the events of a case go in one SQLite table, so each event must be a JSON
object, and the table must hold each event: no two keys of an event may give one
field (`{"a": {"b": 1}, "a.b": 2}`: `flatten()` keeps only one value), and no event
may hold two keys that differ only in
the letter case of their ASCII letters (`comm`, `Comm`), a key that SQLite reads as
`_rowid` or `rowid`, a key with a NUL or a lone surrogate, or a value that SQLite
does not hold as it is (an integer outside 64 bits, `NaN` or `Infinity`, a text with
a lone surrogate). The test is the test of the table itself
(`sigma_eval.event_problem()`; see "Field names" in
[`SEMANTICS.md`](SEMANTICS.md#2-the-record)). `comm` in one event of a case and `Comm`
in another share one column, and the rule reads both; the analysis of a correlation
(its group-by fields, its time) reads them in the same way. `check_sufficiency.py` (R3),
`check_null_safety.py`, `k8s_policy_coverage.py` and `check_provider_mappings.py` read
the sidecars with the same loader, so they name such a line too. A slice of the
benign corpus is named in the same way (see
[The benign corpus](#the-benign-corpus-false-positive-scores)).

`check_sufficiency.py` is the gate on top. It fails a rule that:

- **R0** cannot be split into items, or sits in a `detections/sigma/` that holds
  anything but `*.md` notes and `T<id>/` directories of `*.yml`, `*.cases.jsonl`
  and `*.md`. The rules directory shares the `sigma` package namespace with
  pySigma, so a stray `.py` there would replace pySigma modules. No name there may
  start with a dot: the gates find the rules with the globs `*/*.yml` and
  `*/*.cases.jsonl`, which skip such a name, so a rule in a dotfile
  (`T1040/.hidden.yml`) or in a dot directory would pass every gate unchecked. R0
  also fails on anything in `detections/` or `detections/__pycache__/` named `sigma.*` (a
  `sigma.py` or `sigma.pyc` beside the directory would replace pySigma whole), and
  on any compiled module directly in `detections/`: a name ending in a bytecode or
  extension-module suffix of the running interpreter (on Linux `.pyc`, `.so`,
  `.abi3.so` and `.cpython-3XX-<platform>.so`). A gate run as a script has `detections/`
  first on `sys.path`, so a sourceless `yaml.pyc` there would replace PyYAML, or a
  standard-library module of its name, in every gate, and a binary cannot be
  reviewed. The usual `__pycache__/<module>.cpython-*.pyc` files are allowed.
  `check_sufficiency.py` imports the standard library before `detections/` is on
  `sys.path`, so R0 runs before such a file can be imported. `sigma_eval.py`
  refuses to load in each of these cases too, so every gate that imports it names
  the file and reads no rule. The guard and R0 are two implementations of one rule
  (R0 cannot import the guard), and a gate test plants each kind of name and
  compares the two lists. The walkers of `detections/sigma/` that do not use the
  globs take the list of the guard (`sigma_eval.rule_files()`): the coverage report,
  `k8s_policy_coverage.py` and the self-test of `pipelines/convert_k8s.py` (it gets
  the list before it prints a line). `check_sigma_regex.py`, which does not import
  `sigma_eval.py`, fails on a name that starts with a dot. `sigma check` (sigma-cli)
  reads a dotfile as a rule. The guard runs only when `sigma_eval.py` is first
  imported. It cannot stop a module that a script imports before it
  (`validate_detections.py` and `sigma_explain.py` import PyYAML first, and the
  other gates import some of the standard library first), a plain-source
  `detections/<name>.py`, or a package directory. None of those paths is content,
  so `automerge` turns on auto-merge for them only after a human approves.
- **R1** has no registered positive in a validator `MANIFEST`, or declares a log
  source other than the one that validator proves it on (auditd: `linux/auditd`;
  API server and TRR9003: `kubernetes/audit`, `kubernetes/cri` or, for a `file`
  entry, `linux/file_event`, as the entry says; TRR9002: `kubernetes/audit`; cloud:
  the entry's provider). The benign corpus scores a rule only on the slices of its
  log source, so a rule moved to another log would escape its budget. A documented
  telemetry gap has a `compile_only` waiver and still needs a sidecar positive.
- **R2** has no **verified** negative that breaks a *discriminating* item or a
  filter. A verified negative is a near-miss or filtered case, from the rule's
  cases or (cloud) its hard benign fixture. A no-op, an unrelated event or a
  pre-emulation baseline does not count, and neither does a negative that breaks
  only the surface (`syscall`, `verb`, `eventName`). A correlation is checked base
  by base: each base that has a discriminating item needs its own verified
  negative, a set declared `breaks: [base:<name>]` in which one event misses that
  base by one such item and, marked as the base's match, makes the compiled
  correlation fire (so it is in the right group and window).
- **R3** has a failing or unparsable case, or a sidecar exists without its rule.
- **R4** keys on the emulation's naming or on the environment of its data: its
  detection names an emulation literally (`trr9NNN`, `deteng_`); or the rename
  test, the constant rename or the two together stop it firing; or it has no
  positive to rename; or none of its positives carries an emulation identity, so
  the test renamed nothing (a rule with a `compile_only` waiver is excused); or every verified
  negative breaks only items that the rename flips. The test renames every
  emulation identity in each positive unit:
  - every passing sidecar positive;
  - for a rule the auditd validator runs, a copy of each such positive in which
    every event carries the `exe` and `comm` that the validator's run of each of
    the rule's atomics writes (`/tmp/deteng_val_<8 random>/deteng_<atomic stem>`
    and its first 15 characters), used only if that copy fires;
  - for cloud, each attack record that fires and carries the gate's marker.

  An identity is an emulation name or a gate marker plus the rest of its token,
  so `deteng_afxdp_socket_behavioral` and `trr9026-target` are renamed whole. Each
  unit is renamed twice, with replacements drawn at random for each run, and must
  fire after both. *Same-shape* swaps every letter and digit for another of its
  class, one random substitution for the run. *Neutral* turns each identity into
  random lowercase letters 3 to 8 characters longer. The failure names the original
  identities and which rename stopped the rule, never the replacement. A cloud
  rule's validator gate must also be a `marker(...)`.

  The *constant rename* renames each fixture constant in each positive unit that
  holds one, and the unit must still fire. A fixture constant identifies the
  environment that the cases and fixtures were recorded in, and the data of more
  than one rule share it: the AWS account `123456789012` (the GCP data give the
  same digits to a project and an organization) and its AWS organization
  `o-exampleorgid`, the Azure subscription, the Entra tenants, the GCP project number and project id, and the name and the uid of the
  node of the API server lab's kind cluster (`apiserver-control-plane`; also
  `kind-control-plane`, the node of a kind cluster with the default name). The
  table `FIXTURE_CONSTANTS` in `check_sufficiency.py` holds each constant with its
  reason. A rule that requires one fires in no other account, subscription,
  tenant, project or cluster, and it passes every case. Each constant gets one
  random replacement for each run, of the same form: an id of 12 digits stays 12
  digits, a GUID stays a GUID, a name keeps its length and the place of each
  letter, digit and hyphen, and an AWS organization id keeps its `o-` and its
  length. The replacement is in no rule, case or fixture of the
  tree. A constant matches as a whole token, in any case: no character of its
  form is next to it (a digit for an id of digits, a hex digit for a GUID, a
  letter or a digit for a name), so `projects/745678901234/locations` holds one
  and `1123456789012` holds none. The failure names the constants whose rename alone
  stops the rule (or, when no one constant does, every constant that the unit
  holds), never the replacement. A unit that holds an emulation identity and a
  constant, and that each rename alone leaves firing, is also renamed both ways
  together, and it must still fire: a rule that needs the tenant of the recordings
  or a part of the emulation's names passes each rename alone, but an attack in
  another tenant, with other names, carries neither. The table
  does not hold a value that a rule can read as its discriminating field (a
  principal or its credential, a source address or a range, a region, a client
  version), the id of one object or one record, or a value that the data of one
  rule only hold. A gate test fails when a constant of the table is in no sidecar.

  Not renamed: what precedes the name in its token (the AWS key type in
  `AKIATRR9012...`), source IPs, instance and key ids, timestamps, the uid of a
  principal of the lab cluster, and a constant that the table does not list. Only
  positives are renamed, so a filter keyed on a fixture constant (an allowlist of
  the recording account or node) is not caught here; the benign corpus is the
  check for that. Outside the auditd rules the units are the
  sidecar and the attack fixtures as written, so a positive that carries an
  identity only in a field the rule does not read passes too. A human reviewer
  must catch a rule keyed on any of those.

A waiver is an entry of `waivers` in the proof sidecar of the rule
([`proof/`](proof/)`<ATT&CK-ID>/<stem>.proof.yml`, not content for the merge policy,
so a human approves every entry). The gate reads the waivers only there. An entry
names its `check`, the `reason`, the `digest` of the rule content that the human
approved (the rule's `name`, `id`, `logsource`, `detection` and `correlation`
blocks), its `owner` and its `expires` date:

```yaml
waivers:
- check: chokepoint
  reason: any Events delete is the technique
  digest: 0123456789abcdef
  owner: '@login'
  expires: '2027-12-19'
```

When the rule content changes, the waiver stops excusing the rule, and the gate
prints the new digest for a human to re-approve. The rule's `level`, `status`,
`description`, tags and comments are not part of the digest. A waiver without a
reason, a digest, an owner or a date, with a key or a check that the gate does not
know, a second waiver of one kind, and a waiver whose date has passed each fail the
run, and that waiver excuses nothing.

- `compile_only` (R1): CI collects no telemetry for the rule; a sidecar positive
  is still required.
- `chokepoint` (R2): every positive item is a surface field because the record
  kind itself is the technique (any `add_key`, any Events delete). Any verified
  negative then counts. `base: <name>` waives one base of a correlation.
- `presence` (R2): one positive item and no filter (any static-pod sandbox). No
  negative can be one item from firing, so the proof is the positive case and the
  rule's benign-corpus budget.
- `naming` (R4): the rule keys on a platform's naming template that
  follows the emulation's name (Cognito's `Cognito_<pool>Unauth_Role`); the rename
  keeps the substrings of `keep` (`Unauth`).

It warns (never fails) about *thin* checks (**R5**): rules that exercise fewer than
half as many of their condition items as the median rule of their platform (over
the rules that have any verified negative), or whose negatives break only filters
(or only surface items and filters) and no discriminating selection item. When the
hint starts "No near-miss can break", no case can break the items it names (each is
the only selection item of its branch): add the filtered cases it names, if any, and
keep the warning. If the rule lacks an item that the technique really has (an event
type, a provenance field), record that as a rule defect in
[`RULE_DEFECTS.md`](RULE_DEFECTS.md).

With `--baseline FILE` (the base branch's `--json` report) it also runs the
**ratchet**. The report records every sidecar case by name, with its kind and a
digest (sha256 of its kind, `breaks` and events, not its `why`), and a digest of
every verified negative (its case's, or a cloud fixture record's canonical JSON).
The ratchet fails when:

- a rule of the base is not on the head (deleted or renamed);
- a sidecar case of the base, of any kind, is gone or its kind, `breaks` or
  events changed;
- a verified negative of the base is gone or changed. A fixture negative is named
  by its record's index, so a moved record counts as gone;
- a rule has fewer verified negatives, has lost an item those negatives
  exercised, has fewer passing positive cases, has lost its sidecar, or has
  changed its logsource (or a correlation base's: a moved rule is scored on other
  slices and budgets).

New cases and new rules pass, and so does rewording a case's `why`. A base report
from an older copy of the script carries no digests: the ratchet then compares
those rules' cases and negatives by count and name only, and prints a note saying
so. Not compared: the rule's own detection (a broadened rule that keeps every case
passes here; the change proof and the benign comparison below guard it), and
fixture records that are not verified negatives.

CI's `sufficiency-ratchet` job runs it on every pull request, with the base
branch's own copy of the script. The same job then runs the head's
[change proof](#the-change-proof-each-change-to-a-rule-is-proven)
(`check_mutants.py --base-tree`, on the base tree as data), and the head's
`score_benign.py --baseline-scores` against the base branch's committed
`benign/scores.json`, which fails when a rule raises more benign hits than there,
even inside its budget. Sidecars, rules and `scores.json` are content, for which
`automerge` turns on auto-merge without a human, so the ratchet is what sends a pull
request that deletes or edits a case, deletes or renames a rule, changes a rule in a
way that no case proves, or makes a rule noisier to a human instead. It is not a required check of the `main` ruleset, so it
stops the bot's merge only if it has failed when an `automerge` evaluation runs,
before the required checks finish; if they finish first, GitHub merges (see
[Branch protection](benign/README.md#branch-protection-what-binds-a-manual-merge)).

A case that shows a rule defect stays as it is. Record the defect in
[`RULE_DEFECTS.md`](RULE_DEFECTS.md), the tracker for the next rule-fix pull
request, and never weaken the case.

```
python3 detections/rule_cases.py --atoms detections/sigma/T1040/afinet_raw_socket.yml  # the items `breaks` can name
python3 detections/rule_cases.py                     # every rule's cases
python3 detections/check_sufficiency.py              # the gate (CI: detection-quality / check-sufficiency)
python3 detections/check_null_safety.py              # same hits in two- and three-valued logic (CI: null-safety)
python3 detections/check_variants.py                 # same hits under each representation variant (CI: representation-variants)
python3 detections/check_mutants.py --base-tree ../base   # each change to a rule's logic is proven (CI: sufficiency-ratchet)
```

## The change proof (each change to a rule is proven)

The cases of a rule prove what they test, and nothing more. A pull request that adds
a dead item, an allowlist name with no case, a list value that no positive needs or
a wider value in place passes every gate above: its cases still hold, its benign
hits do not rise, and the ratchet compares cases, not what the rule matches.
`check_mutants.py` compares the rule with the rule of the base branch:

> Each change to the logic of a rule, undone alone, must change a verdict on the
> head's own evidence.

`--base-tree DIR` is a checkout of the base branch. The gate reads its rule files
as data: no script and no requirement of the base runs. It pairs each head rule
with a base rule by its Sigma `id`, then by its path. A pair whose `detection`,
`correlation` and `logsource` blocks are equal is unchanged and not judged (a
reworded title, description, tag or falsepositive, or a new id, is no change). The
base rules of a correlation are paired by `name`, then by `id`; one base rule left on
each side is a pair (a new name and a new id), and more fail closed. For each change
of a changed pair, the gate builds an **undo mutant**: the head rule with that one
change undone.

| Change in the head | Undo mutant | Key (example) |
|---|---|---|
| an added block | the value that its operator in the head condition ignores: under an `or` (also `1 of x_*`) the block never holds, under an `and` (also `all of x_*`) it always holds; each `not` between them turns this round | `sel-block:sel_pod_procmount` |
| an added map of a list of maps | the map is dropped | `sel-map:sel[1]` |
| an added item | the item is dropped | `sel-item:afinet_raw_socket.success` |
| an added list value | the value is dropped | `flt-value:allowed_processes.comm="nc"` |
| a changed item (value or modifiers; a list that gains and loses values) | the base item in its place | `flt-changed:allowed_processes.comm` |
| a removed item, value, map or block | added back where its container still exists | `sel-removed:sel.a0` |
| a changed condition | the base condition, with the removed blocks back | `condition` |
| a changed correlation key (`type`, `rules`, `group-by`, `timespan`, `condition`) | the base value | `corr-timespan` |

The item is named as `rule_cases.py --atoms` names it, after `<base rule>/` in a
correlation file. The side is `sel` (under no `not`), `flt` (under a `not`), `mix`
or `unused`. A list that is only reordered is no change (but the `rules` of a
`temporal_ordered` correlation keep their order). A change that cannot be undone
alone fails closed, and a human decides: a renamed block (a removed block and an
added block with the same definition), an added block that must hold in one place
of the condition and must not hold in another, maps that moved, maps that changed
where maps were also added or removed, a switch between a plain rule and a
correlation, an undo that does not compile. An added block that is the whole
condition has no undo of its own: the undo of the condition holds it. A changed
`logsource` is never proven: the compiled query does not read it (the ratchet above
fails it too).

An undo mutant is **killed** when one event set of the head tells it apart from the
head rule: a positive case stops firing; any other case starts firing; the attack
fixture of a cloud rule loses a hit; the benign fixture, or a slice of the benign
corpus that the rule reads, gains a hit. A fixture or a corpus slice compares the
events that the hits hold, not the hits: a correlation with a wider timespan groups
the same events in other alerts, and that is no hit gained. A corpus slice that
loses a hit does not kill: that undo is the quieter rule. An event set on which the
head itself fails is skipped. Each event set is judged by default and under each
variant of [`check_variants.py`](#representation-variants-one-oracle-other-stores)
(`compact`, `sorted`, `multi`, `cs_like`, and `re2` when the module is installed),
and one representation is enough: an anchored value for the elements of a list
(K72) is proven under `multi`, a letter-case fix (C18) under `cs_like`, and a blank
after a colon of a JSON text (C17) under `compact`. An undo is equivalent, with
nothing to prove, when its compiled query is the head's query, or when its items
compile to the head's items and the two conditions give the same value for each
assignment of true, false and NULL to the items (up to 10 items; for example the
terms of a condition in another order). The head and its undo mutants share the
tables of each event set and the truth of each item, so an undo pays only for its
own query and the items that it changes.

For each undo mutant that is not killed the gate prints
`  [RATCHET] <rule>: change not proven: <key>`, and for each change that cannot be
undone alone `  [RATCHET] <rule>: change cannot be undone alone: <what>; a human
decides`. Exit 0 when it prints no such line, 1 when it does, 2 on a structural
fault (no base tree, a base tree without a rule file, a rule file that cannot be
read, a changed or new head rule that does not compile or whose sidecar has an
error, a variant that is not in force). To make a change pass, add the case that
tells it apart: for an allowlist name, a filtered case of that name; for a new value,
a positive that needs it; for a narrowing, a negative that the base rule fires on.
No case can tell apart an equivalent rewrite that the gate does not see as
equivalent (a regular expression written in another form, for example): it fails as
a change not proven, and a human decides (merge the pull request by hand). A rule
with no base pair is new: the gate prints the discriminating items whose drop no
evidence tells apart
(`check_sufficiency.discriminating_atoms`), and does not fail on them. `--json`
writes the report, and `--self-test` checks the undo builder and the kill test on
constructed rules.

The gate runs no witness search and samples no regular expression, so two runs give
the same report. It does not judge what the head rule matches as a whole, only the
change: a rule that the base already held as it is passes. A rule split into two
files moves logic into a new rule, which is report only. The evidence is the
head's own: a pull request can add an item together with the synthetic case that
kills its undo ([`docs/ROADMAP.md`](../docs/ROADMAP.md), R6). The
`sufficiency-ratchet` job runs the gate after the sufficiency ratchet, also when the
base has no `check_sufficiency.py`; it is not a required check, so a human merges a
pull request that it fails, as for the other ratchets.

## Portable regular expressions

The validators prove every rule with pySigma's SQLite backend, whose `REGEXP` is
Python's `re`. Python accepts constructs that other Sigma backends reject or read
differently, so every `|re` value must stay inside a subset that each main backend
runs with the same meaning. [`check_sigma_regex.py`](../.github/scripts/check_sigma_regex.py)
enforces it (CI: `validate-detections` / `sigma-lint`). It also fails on each name that
starts with a dot in a directory that it walks, and does not read it as a rule (see
R0 above):

```
python3 .github/scripts/check_sigma_regex.py                # every |re value in detections/sigma
python3 .github/scripts/check_sigma_regex.py --require-re2  # also compile each one with RE2 (pip install google-re2)
```

**The subset** is the intersection of these sources:

| Source | What it allows |
|--------|----------------|
| [Sigma specification, modifiers appendix](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-modifiers.md) (`re`, sub-modifiers `i` `m` `s`) | "PCRE with the following metacharacters": `.`, `^ $`, `* + ? {n,m}`, `[a-z] [^a-z]`, `\|`, `()`; "other metacharacters are unsupported" |
| [RE2 syntax](https://github.com/google/re2/wiki/Syntax) (Go-based backends) and the [KQL regex dialect](https://learn.microsoft.com/kusto/query/regex) (Microsoft Sentinel) | RE2: no lookaround, no backreferences, no possessive quantifiers, no atomic groups, no `\Z`, repetition counts up to 1000. KQL documents its own dialect (lazy quantifiers, inline flags, `\<` `\>` word boundaries, class set operators), so the subset avoids the constructs whose meaning differs |
| [Lucene RegExp](https://github.com/apache/lucene/blob/main/lucene/core/src/java/org/apache/lucene/util/automaton/RegExp.java) (Elasticsearch [`regexp` / `query_string`](https://github.com/elastic/elasticsearch/blob/main/docs/reference/query-languages/query-dsl/regexp-syntax.md) and ES\|QL `RLIKE`) | no anchors (a pattern matches the whole value), no `(?` groups or inline flags; `"` `#` `@` `&` `~` `<` `>` are operators; a backslash before a letter other than `d D s S w W` is an error (Lucene 9+) |
| Splunk (PCRE) | everything above |

So a `|re` value may use: literal characters; a backslash before a punctuation
character (a literal); `.`; `^` only as the first character and `$` only as the last;
greedy `* + ?` and `{n}` `{n,}` `{n,m}` (n, m at most 1000); `[...]` and `[^...]` with
ranges; `|`; plain `( )` groups; `\s` and `\S`; the sub-modifiers `|i` and `|s`. Written
differently:

| Construct | Write instead |
|-----------|---------------|
| `(?=` `(?!` `(?<=` `(?<!` lookaround | split the test into Sigma items, values or selections and combine them in the condition |
| `(?:...)` | `(...)` (no rule uses a backreference, so the groups match the same) |
| `(?i)` and other inline flags | the `\|re\|i` (or `\|re\|s`) sub-modifier |
| `\d` `\w` `\D` `\W` | `[0-9]` `[A-Za-z0-9_]` `[^0-9]` `[^A-Za-z0-9_]` (Python and KQL read the shorthand as Unicode classes) |
| `\n` `\t` `\x..` `\u....` | `\s`, `\S`, or a class such as `[^\S ]` (whitespace other than a space); Lucene rejects the escape, and a raw line break ends a KQL or SPL string literal |
| `\A` `\Z` `\z` `\b` | `^` first or `$` last; a class for a word edge |
| lazy `*?` or possessive `*+`, atomic `(?>` | the greedy form (a lazy quantifier does not change whether a regex matches) |
| bare `"` `#` `@` `&` `~` | `\"` `\#` `\@` `\&` `\~` (inside `[...]` they are plain) |
| bare `<` `>` | `[<]` `[>]` (`\<` is a word boundary in KQL) |
| a bare `{` `}` `]` outside a quantifier or class | `\{` `\}` `\]` |
| `[` and `&&` `--` `~~` `\|\|` inside a class | an escaped `\[`; KQL reads the pairs as set operators |
| a value over 1000 characters | Elasticsearch's `index.max_regex_length` default; split it |

**Two differences stay in the subset.** Python and RE2 accept these two forms and give
different answers. `$` as the last character matches before a last line break in
Python and not in RE2. `\s` matches a no-break space in Python and not in RE2. The
`re2` variant of [`check_variants.py`](check_variants.py) runs each `|re` item with RE2
on every case and fixture; [`SEMANTICS.md`](SEMANTICS.md#7-regular-expressions) names
the two probes.

**Differences no lint removes.** A backend must still translate the edges. A check with
pySigma 1.5.1 (`pySigma-backend-elasticsearch` 2.1.1) and Lucene 10.1 found these:

- **Anchors.** Lucene has no anchors and matches the whole value, so a search-style
  `|re` needs `.*` around it (drop it where the pattern starts with `^` or ends with
  `$`). pySigma's Lucene backend does not add it today.
- **Case folding.** pySigma renders `|re|i` as an inline `(?i)` for Lucene, ES|QL
  `RLIKE` and EQL `regex~`. Lucene reads `(?i)` as the literal characters `?i`, with no
  error, so a converted `|re|i` value never matches. Use the regexp query's
  `case_insensitive` flag, or fold the case with classes (`[hH][tT][tT][pP]`), as
  `T1546/k8s_admission_webhook_repointed_to_url.yml` does for its URL scheme. These
  rules still use `|re|i`: `T1611/k8s_podspec_host_access.yml` and
  `T1611/k8s_podspec_controller_host_access.yml` (the capability names),
  `T1098.001/azure_managed_identity_federated_credential_backdoor.yml` and
  `T1537/aws_efs_file_system_policy_made_public.yml`.
- **A `/` in a field name.** pySigma's Lucene backend does not escape `/` in a field
  name, and `query_string` reads it as the start of a `/regex/` term, so the query does
  not parse. Escape it as `\/`. The keys are annotation and label keys
  (`kubectl.kubernetes.io/last-applied-configuration`,
  `seccomp.security.alpha.kubernetes.io/pod`, `batch.kubernetes.io/job-name`,
  `kubernetes.io/config.source`) and strategic-merge directive keys
  (`$deleteFromPrimitiveList/<name>`). The rules: `T1611/k8s_podspec_confinement_disabled.yml`,
  `T1685/k8s_enforcer_workload_removed.yml`, `T1685/k8s_security_tool_workload_removed.yml`,
  `T1053.007/k8s_cri_job_pod.yml`, `T1543.005/k8s_cri_static_pod_start.yml` and
  `T1070/k8s_namespace_deleted.yml` (the audit annotation key
  `annotations.audit.k8s.io/truncated`). KQL
  needs bracket access (`requestObject.spec['$deleteFromPrimitiveList/replicas']`) for a
  key with `.`, `/` or `$`.
- **A `:` in a field name.** pySigma's Lucene backend does not escape `:` in a field
  name either, and `query_string` reads it as the end of the field name, so the query
  does not parse. Escape it as `\:`. The keys are IAM condition keys in a field name
  (`requestParameters.bucketPolicy.Statement.Condition.StringEquals.aws:PrincipalOrgID`).
  The rule: `T1537/aws_resource_policy_made_public.yml`. A check that converted every
  rule with the Lucene backend and parsed each query with Lucene 10.1.0's classic
  `QueryParser` (leading wildcards allowed) found these two notes complete: 65 queries
  parse, and the 7 that do not are the rules these two notes name (the 4 correlation
  rules do not convert to Lucene).
- **`|exists` on EQL.** pySigma's EQL backend cannot convert `|exists` ("Field exists
  expressions are not supported"). Write `<field> != null` there. It affects
  `sel_smp_directive` in both T1685 workload rules, and `T1053.007/k8s_cri_job_pod.yml`.
  Lucene (`_exists_:`), ES|QL (`is not null`) and Splunk (`=*`) convert it.
- **`not` and a missing field.** Sigma's `not` is null-safe: a record without the
  filter's field does not match the filter, so the rule still fires. The SQLite backend
  that the validators use wraps each negation as `NOT COALESCE(<test>, 0)`, which keeps
  that meaning. ES|QL and other SQL-semantics backends use three-valued logic: a test on
  a missing field is NULL, `NOT NULL` is NULL, and `WHERE` keeps only true. So
  `and not <filter>` drops every record that lacks the filter's field, and no validator
  sees it. [`check_null_safety.py`](check_null_safety.py) (CI: `detection-quality` /
  `null-safety`, for every rule, with no exemption list) runs each rule in both logics
  over every sidecar case and every cloud fixture, and fails when any hit differs. A
  failure names the rule, the case or fixture, the record, and each negation whose
  operand is NULL (a `not`, or a `|neq` item), with the items and the fields that make
  it NULL. The three-valued run is `sigma_eval.compile_rule(path, three_valued=True)`
  (`NOT (<test>)` with no `COALESCE`) on `sigma_eval.EventTable(events,
  three_valued=True)`, where a regular expression on a missing field is NULL too. Two
  null-safe forms keep the two-valued verdict of the plain `not`
  (`sigma_explain.py`, `PlainRule.null_helpers()`, defines them):
  - **Guard.** A filter whose every map reads the field that a record can lack: OR it
    with a block that the field is absent,
    `(sel_no_dry_run_body or not filter_dry_run_delete_body)`. The `not` can also take an
    OR of such filters (`not (filter_a or filter_b)`, `not 1 of filter_*`) or an AND
    with one of them. For a `not` over blocks on different fields, apply De Morgan's laws
    until each `not` takes blocks that one guard covers, then guard each one (both
    `T1098.001/aws_github_oidc_role_trust_*` rules). A `|neq` item is a `not` inside the
    item, which no guard can reach: write it as a filter block with a guard. A guard
    covers only the fields it names: any other field that the filter reads (`verb` in
    the dry-run and namespace-teardown filters) must be one that the log source writes
    on every record the rule matches (`--absent`, below, probes this on the cases). A
    guard on several fields holds only where all of them are absent, so where one is
    present and another is absent the negation can stay NULL. The check accepts it only
    when each map of the filter is one item that holds on any value of one of its fields
    (`field: '*'` or `field|exists: true`: the S3 single-statement and Lambda scope
    filters); for any other filter, use one guard per field.
  - **Copy.** A filter whose maps read different fields (a policy in one of six fields, a
    query or a body dry run): repeat each map as a block of its own, and read each one
    only where its field is present,
    `not (filter_scoped and ((filter_scoped_condition_key and not sel_no_condition_key) or
    (filter_scoped_policy and not sel_no_policy)))`. Each term reads its copy only where
    every field that the copy tests is present, with one guard per field
    (`filter_x_a and not sel_no_a and not sel_no_kind` for a map on two fields), so the OR
    holds exactly where the filter holds, and it is never NULL. The filter stays, so the
    cases' `breaks` still name its items. Do not write the copy with `|exists: true`
    items: the EQL backend cannot convert them (above), and the graders do not see such a
    copy as one.

  A positive block that no `not` holds needs no guard: `WHERE` drops a NULL there, as it
  drops false. The check also fails, whatever the records hold: a guard on a near
  spelling of a field that its filter reads (one that differs only in letter case, or by
  a typo, is true on every record, so on Lucene, Splunk and ES|QL the filter never
  applies); a guard on a field that only some maps of its filter read (it holds where a
  map on another field holds, so it changes the rule); a guard on several fields whose
  filter it does not keep from NULL; a copy that does not repeat its filter's maps
  exactly, or that tests a field that no guard of its term covers; and a rule field (of
  a correlation also a group-by field, the counted field and the time) that a record of
  a case carries in another letter case, also beside a record that holds the field
  (SQLite matches column names without regard to case, so there every offline gate
  reads the record's field). A
  `field: null` block ORed with a `not` on other fields is an ordinary selection
  (`sel_no_mfa or not filter_sso`), and so are `<block> and not <null block>` terms
  when no block ANDed with them has maps with the same keys. If the check reads a real
  selection as a broken guard, write `sel_no_x or not filter` as
  `not (filter and not sel_no_x)`, which means the same and is not read as a guard; if
  it reads selections as a broken copy, write each `sel_x and not sel_no_x` as
  `not (sel_no_x or not sel_x)`. The
  graders do not count a guard or a copy as an item of the rule: `check_sufficiency.py`
  and `rule_cases.py` grade each rule without them (`PlainRule.stripped()`), so a guard
  is no discriminating item, no R5 count and no hint target, and a case whose `breaks`
  names one fails. The validators' miss explanations and the benign grading of
  `validate_cloud_detections.py` read the same view, so no explanation names a guard
  as the item to flip.

  The guard is in the three T1611 pod-spec rules, both T1685 workload rules,
  `T1685/k8s_admission_webhook_disabled.yml`, `T1070/k8s_events_deleted.yml`,
  `T1070/k8s_workload_deleted_evidence.yml`, both GCP attribute-condition rules, both
  `T1098.001/aws_github_oidc_role_trust_*` rules, the S3 single-statement and Lambda
  scope filters of `T1537/aws_resource_policy_made_public.yml`, on `errorCode` (written
  only when a call returns an error) in the eight T1537 rules and
  `T1550.001/aws_eks_irsa_web_identity_assumed_off_cluster.yml`, and on `user.username`
  in `T1053.007/k8s_job_create.yml`, `T1070/k8s_events_deleted.yml`,
  `T1070/k8s_workload_deleted_evidence.yml`, `T1098.006/k8s_rbac_write.yml` and
  `T1552.007/k8s_secret_token_request.yml`. The copy is in
  `T1537/aws_resource_policy_made_public.yml`, `T1537/aws_eventbridge_bus_made_public.yml`
  and `T1070/k8s_namespace_deleted.yml`.

  On the Wave 3 `main` (`861f97b`) the check found 17 rules that lost positives: the
  three T1070 delete rules, the eight T1537 public-exposure rules (the seven with
  sidecars and `aws_ssm_document_shared_publicly.yml`, through its attack fixture),
  `T1550.001/aws_eks_irsa_web_identity_assumed_off_cluster.yml`, both
  `T1098.001/aws_github_oidc_role_trust_*` rules,
  `T1098.001/gcp_workload_identity_pool_provider_created.yml`,
  `T1199/gcp_workforce_pool_provider_no_attribute_condition.yml` and
  `T1685/k8s_admission_webhook_disabled.yml` (its delete-body dry-run filter dropped
  every delete without a body, Procedures A and B included). The record of a request
  that fails authentication has no `user.username` (a 401 at stage `ResponseStarted`
  with no request body; apiserver v1.36.4 `WithFailedAuthenticationAudit` and
  `audit.LogRequestMetadata`), and five rules fire on that attempt in two-valued logic
  only: `T1053.007/k8s_job_create.yml`, `T1552.007/k8s_secret_token_request.yml`, and,
  for a `deletecollection`, `T1098.006/k8s_rbac_write.yml`,
  `T1070/k8s_events_deleted.yml` and `T1070/k8s_workload_deleted_evidence.yml` (the last
  two are among the 17). Each of these five sidecars now holds that record as a
  positive, and with them the check fails 20 rules of that `main`. All 20 now have a
  null-safe form, with every earlier case verdict and benign score the same as before.
  The OpenShift branches that wave 4 adds to `T1565.001/k8s_coredns_configmap_modified.yml`
  have no 2xx selection either, so their DNS Operator filter carries the same guard, and
  the sidecar holds a 401 positive for each branch.
  **Limit:** the check proves null safety on the records that the cases and fixtures
  hold. A filter on a field that every positive carries is never tested absent;
  `check_null_safety.py --absent` lists those fields (information only). It lists these
  today, and no record that the rule can match lacks the field:
  - `requestURI`: a field of the Kubernetes audit event with no `omitempty`, which
    `audit.LogRequestMetadata` sets on every record (apiserver v1.36.4
    `pkg/apis/audit/v1/types.go`, `pkg/audit/request.go`).
  - `user.username` in `T1070/k8s_namespace_deleted.yml`, both T1685 workload rules,
    `T1685/k8s_admission_webhook_neutered.yml`, `T1098.006/k8s_rbac_privileged_grant.yml`
    and `T1098.006/k8s_rbac_sensitive_permission_grant.yml`: absent only on the record of
    a request that fails authentication, whose `responseStatus.code` 401 the 2xx
    selection of the first three rejects, and which holds no request body for the body
    selections of the others.
  - `responseStatus.code` in `T1685/k8s_admission_webhook_neutered.yml`: absent only on
    a `RequestReceived`-stage record, which holds no request body for its selections.
  - `objectRef.name` in the aggregation-controller filter of
    `T1098.006/k8s_rbac_sensitive_permission_grant.yml`: absent only on a create, and the
    controller's bootstrap role (`escalate`, `get`, `list`, `watch`, `update` and `patch`
    on clusterroles, Kubernetes v1.36.4
    `plugin/pkg/auth/authorizer/rbac/bootstrappolicy/controller_policy.go`) cannot create,
    so the API server refuses such a create before it reads the body.
  - CloudTrail's `sourceIPAddress` ("Optional: False" in the CloudTrail record
    contents), the Azure Activity Log's `resultType` (the event's `status.value`, MS
    Learn "Azure Activity Log event schema"), auditd's `comm`, `exe`, `euid` and `a1`,
    and the file sensor's `Image`.

  For a field that a record can lack, add a positive case without it and guard the
  filter.
- **`.` and a line break.** In Python, RE2 and PCRE `.` does not match a line break
  unless `|re|s` is set; in Lucene it always does.
- **`\s`.** `\s` is `[\t\n\r ]` in Lucene (no vertical tab or form feed), ASCII
  whitespace without the vertical tab in RE2, and Unicode whitespace in Python and KQL.
  A rule that must split on the blanks of a Unicode-aware parser (the CoreDNS Corefile
  lexer) lists U+00A0 and U+0085 as literal characters in its class; write such a value
  as a YAML double-quoted string with `\u00A0`/`\u0085` escapes, because PyYAML folds a
  raw U+0085 into a line break. No portable construct names a carriage return, vertical
  tab or form feed alone.
- **Determinization budget.** A long pattern can exceed Lucene's default determinization
  budget (`max_determinized_states`, 10,000). A check with Lucene 10.1's `RegExp`
  found that every `|re` value (321 at this writing; the 32 that the null-safe filter
  copies added later are YAML aliases of values in that set) parses and fits the budget. With
  case folding (`ASCII_CASE_INSENSITIVE`, as the `case_insensitive` flag uses), the
  largest is the JSON-patch capability grammar of
  `T1611/k8s_podspec_controller_host_access.yml` (8,094 states); without it, the
  JSON-patch root grammar of `T1565.001/k8s_coredns_corefile_poisoned.yml` (7,986
  states). Each value, wrapped in `.*` (no `.*` before a leading `^` or after a
  trailing `$`), gives the same verdict as Python and RE2 on every case, fixture and
  benign-corpus value of its field.

## Provider field mappings (AKS, GKE, EKS)

The Kubernetes audit rules read the `audit.k8s.io/v1` Event, the shape the CI clusters
write and EKS sends to CloudWatch Logs. AKS (`AKSAudit` / `AKSAuditAdmin`) and GKE
(Cloud Audit Logs) store the event in other shapes, so
[`pipelines/`](pipelines/README.md) holds a pySigma pipeline for each
(`kubernetes_aks_auditlogs.yml`, `k8s_gke.py`) and a converter (`convert_k8s.py`, with
a workaround for the Kusto backend's quoting of dotted field names and five related
defects).
[`check_provider_mappings.py`](check_provider_mappings.py) proves each mapping offline:
it transforms every event of every sidecar case into the provider's record, and the
rule's verdict and the events each block holds on must be the same in both shapes, in
each variant of a JSON list's text (key order kept, and keys sorted). A rule the
provider cannot express fails conversion and is NOT PORTABLE, with the reason; an
accepted difference is a human-approved `EXPECTED_LOSS` entry. Anchors
(`pipelines/anchors/`) check the transforms against records or column references from
Google- and Microsoft-authored sources. A sidecar that `rule_cases.py` refuses is an
`ERROR` line that names the rule and the line, and the case when the line has a name
(as `rule_cases.py` names it): the run checks every other rule and fails, and it does
not write `pipelines/mapping_results.json` (`--write`) or compare it (`--check`),
because the rule is not in the results.

```
python3 detections/check_provider_mappings.py --check   # CI job provider-mappings (not required)
python3 detections/check_provider_mappings.py --self-test
python3 detections/check_provider_mappings.py --propose # after a Kubernetes rule or case change; then --write
python3 detections/pipelines/convert_k8s.py aks detections/sigma/T1609/k8s_pod_exec_attach.yml
#   (convert_k8s.py aks needs: pip install -r detections/requirements-convert.txt)
```

At this commit, on the `AKSAudit` table AKS keeps 28 of the 31 rules exactly, 1 with an
approved loss
([RULE_DEFECTS.md K43](RULE_DEFECTS.md#k43-k8s_rbac_privileged_grant-the-aggregation-clause-needs-the-api-servers-key-order))
and 2 not portable (no `ImpersonatedUser` column); GKE keeps 13, 5 with approved losses
(JSON-patch bodies, whose GKE form no public record shows, and the K43 key order)
and 13 not portable (no request URI, no HTTP status, no audit level, no impersonated
groups). On `AKSAuditAdmin` (no `get` and `list`) and on GKE without Data Access logs,
8 rules also lose positive cases. 16 rules match a JSON list as its text,
which a backend that explodes arrays cannot do; [`pipelines/README.md`](pipelines/README.md#rules-that-read-a-list-as-its-json-text)
lists them and says what a backend pipeline must map. The machine-readable result is
[`pipelines/mapping_results.json`](pipelines/mapping_results.json). No query has run on
a live AKS or GKE log yet (backlog issue #55).

## Representation variants (one oracle, other stores)

Every validator and gate runs a rule in one way: the query of pySigma's SQLite
backend, on the table that `sigma_eval.flatten()` builds. That is one backend on one
representation of the records. A real store decides four things in its own way: the
JSON text of a list, a list as one value or as many, the letter case of a `LIKE`
match, and the regex dialect. A rule that holds only for the way of the oracle passes
every other gate. [`SEMANTICS.md`](SEMANTICS.md) says what the oracle decides and
what other stores do.

[`check_variants.py`](check_variants.py) (CI: `detection-quality` /
`representation-variants`, a hard gate for every rule) runs each rule again on every
sidecar case and cloud fixture, once for each variant, and compares the hits with the
default run:

| Variant | What changes |
|---------|--------------|
| `compact` | A list is JSON text without blanks (`[{"a":1,"b":2}]`). The default text has a blank after each `,` and `:`. |
| `sorted` | As `compact`, and the keys of each object are sorted. |
| `multi` | A list is not text: the field has one value for each element (an object as its JSON text), and an item holds when it holds on one value. |
| `cs_like` | `LIKE` does not ignore letter case, so `\|contains`, `\|startswith`, `\|endswith` and a wildcard value are case-sensitive. |
| `re2` | A `\|re` item is a search with RE2, not with Python's `re`. It needs the module `re2` (google-re2). Without it the variant does not run and the report says so; CI passes `--require-re2`. |

A difference is a **loss** (a record that fires by default does not fire) or a
**gain** (a record that is quiet by default fires). An event set that loses one hit
and gains another has the fault `loss+gain`. On a positive case or an attack
fixture a loss is a miss of the technique on that representation. On a near-miss, a
filtered case, a confounder, a benign case or a benign fixture a gain is a false
positive there. Each difference names the items whose truth changed and the value
that they read. A near-miss or a filtered case that stays quiet, but whose `breaks`
item is no longer one flip from a hit, is a `note` row (weakened); it does not fail.
The gate makes that note for a plain rule under `compact`, `sorted`, `cs_like` and
`re2`. It does not make it under `multi`, or for a correlation rule: a negative case
that is weakened there is not reported.

The gate does not model a store that explodes a list into leaf fields or indexed
keys: such a store cannot run a rule that reads a list as text.
`check_provider_mappings.py` prints that mode (`exploded`) as a warning for the
Kubernetes audit rules. The gate reads the cases and the fixtures, not the benign
corpus.

The proof sidecar of a rule ([`proof/`](proof/), the format of detproof) lists each
difference of the rule that is accepted, under `expected_differences`: the variant,
the case or fixture (`source: case` and its name, or `source: evidence` and the path
of the fixture), the `owner` (the person or team that accepted it), the fault, the hits that are
lost and gained, the items, a reason (`KEY_ORDER`, `LIKE_CASE`, `LIST_TEXT`), a `why`
sentence and, where one exists, the open entry of
[`RULE_DEFECTS.md`](RULE_DEFECTS.md) that tracks it. The reason names the cause of
the variant: the item needs the key order of the record, the item is a `LIKE` test,
or the item reads a field that is a list. The gate refuses a reason of another
variant, and it proves one thing about a reason: it refuses `KEY_ORDER` when the
event set differs as `compact` text too. The `why` sentence says why the rule needs
that, and a person judges it: the gate fails only a `why` that is empty, or that
starts with `TODO` after any white space (the text that `--propose` writes starts
so). An entry is a human approval,
as a waiver or a budget is: propose it in the pull request (`--propose` prints the
list that a run shows), and the maintainer approves it when the pull request merges.
The gate fails on a difference that is not listed, on an entry whose difference
changed, and on an entry that shows no difference (stale). On a pull request the
`sufficiency-ratchet` job compares the list with the list of the base branch
(`--baseline-expected`): an entry that the base does not hold as it is on the head
fails that job. The file is not content for the merge policy.

```
python3 detections/check_variants.py              # every rule; about 10 s
python3 detections/check_variants.py --require-re2   # as CI runs it (needs google-re2)
python3 detections/check_variants.py -v detections/sigma/T1537/aws_resource_policy_made_public.yml
python3 detections/check_variants.py --self-test  # the golden probes and constructed rules
python3 detections/check_variants.py --probes     # the golden probes as a table
python3 detections/check_variants.py --check-doc  # the probe table of SEMANTICS.md is current (CI)
python3 detections/check_variants.py --write-doc  # write that table
python3 detections/check_variants.py --propose    # the expected list that this run shows
```

A golden probe is one detection on one record, with its answer by default and under
each variant. The self-test proves each answer. Before a rule runs, each variant must
be in force: each probe that names the variant gives the answer that the gate
declares for it, and one of these answers is not the default answer. If not, the gate
stops with exit code 2 and names the variant.
[`SEMANTICS.md`](SEMANTICS.md#10-the-golden-probes) holds the table of the probes, and
its text names the probe that proves a statement about the oracle. After a change to
the probes, run `--write-doc`. The job fails (`--check-doc`) when the table of the
document is not the table of the run, when the text names a probe that the gate does
not hold, and when a probe has no name in the text.

When the gate fails on your rule, correct the rule first. Write the item so that it
holds with white space on each side of a colon and without it (closed entry C17 of
`RULE_DEFECTS.md` shows the form), for each letter case of a value that the sender
chooses (closed entry K71 shows the form: character classes in a `|re` value), for
each key order, and for a list as text and as one value for each element (closed
entries K72 and C20 show the form for one element: two `|re` values, one with the
JSON quotes of the element and one anchored with `^` and `$`;
[`SEMANTICS.md`](SEMANTICS.md#4-lists) section 4). Propose an entry only for a
difference that the rule cannot remove, such as an item that reads the whole text of
a list on purpose.

## The benign corpus (false-positive scores)

The hard gate answers "does the rule key on the technique?". The **benign corpus**
([`benign/`](benign/README.md)) answers the production question: "how often does it
fire on ordinary activity?". [`score_benign.py`](score_benign.py) runs every rule
over versioned slices of benign activity (admin, developer, CI/CD, controller and
service traffic, including legitimate near-miss tools). Every committed slice is
synthetic today, generated from templates modelled on documented real activity, so
a rule's hits there are presence indicators, not production rates. It reports
hits, the rate per 10,000 events, and the distinct processes or principals behind
them. Per-rule budgets decide whether an overrun is a warning (`shadow`) or a
failure (`enforce`). A committed snapshot (`benign/scores.json`) makes every change
in a rule's false-positive count visible in review. A budget leaves headroom above
a rule's hits at the committed seed, so on a pull request `sufficiency-ratchet`
also fails any rule with more hits than in the base branch's snapshot (fewer hits
pass). The kind cluster's
pre-emulation audit log and a live Ubuntu-runner workload are scored in CI too, in
shadow mode. A hit that a rule defect explains is tracked in
[`RULE_DEFECTS.md`](RULE_DEFECTS.md). The gate puts the events of each slice in one
SQLite table. Keys of two events that differ only in letter case (`eventName` in one
event, `EventName` in another) share one column. The gate tests each event of each
slice before it scores, also of a slice that no rule reads. An event that one table
cannot hold (it holds both keys, a key `rowid` or `_rowid`, or a value that SQLite
does not hold as it is; see "Field names" in [`SEMANTICS.md`](SEMANTICS.md#2-the-record))
ends the run with exit 1 and one `ERROR` line that names the slice, the event and the
keys, and no rule is scored:

```text
ERROR: the slice planted-key-case-clash v1 (detections/benign/slices/aws/planted-key-case-clash.json), event 1 of 1: keys that differ only by case: EventName / eventName, which SQLite reads as one column name. No rule is scored on the benign corpus.
```

```
python3 detections/score_benign.py                  # report
python3 detections/score_benign.py --check --enforce  # what CI runs
python3 detections/score_benign.py --baseline-scores base-scores.json  # any rule noisier than that snapshot? (CI: sufficiency-ratchet)
```

## Explained failures

A red run says *why* it failed. Every validator prints, under each failing line:

- the match count of every detection block and item, over all events or the
  emulation's own events;
- the nearest event, item by item, with the values it carried;
- a hint when the rule reads a field that no event carries (an audit level or
  field-name problem rather than rule logic).

A broken control prints the events behind its hit. A Linux control that is not
held as declared prints what it is built to break, its grade, and its nearest
event, item by item. A Linux control that exited with another code than 0, or
that wrote to stderr, prints that beneath its row. A row of the Linux `CONTROLS`
table that cannot be used prints one line that names the row and the fault. A
Linux case prints its kernel-probe result. `--json PATH` writes the same results
machine-readably for an agent to parse.

## The detproof shadow run

[detproof](https://github.com/vasquja/detproof) is the public harness that holds the
offline gates of this directory without its content: the cases gate, the sufficiency
gate, the evidence replay of the cloud fixtures, the benign budget, the regex lint,
the representation variants and null safety. The workflow
[`detproof-shadow`](../.github/workflows/detproof-shadow.yml) runs the rules, cases,
cloud fixtures and benign corpus of this repository through detproof, and compares
each result with the result of the gate here. It is a shadow: it fails no pull
request, and the gates of this repository decide.

detproof reads the decisions of a person from a proof sidecar for each rule
(`<stem>.proof.yml`). They are committed in [`proof/`](proof/), one folder for each
technique (not beside the rule: each gate here reads every `*.yml` of `sigma/` as a
rule). A sidecar is the source of what it holds, and no registry is left:
`validate_cloud_detections.py` reads the evidence of a cloud rule (its `MANIFEST`
is the list of the `evidence` entries of all sidecars), `check_sufficiency.py` the
waivers, `score_benign.py` the budget and `check_variants.py` the expected
differences. An entry of `evidence` holds three keys of this repository that
detproof does not know (`trr`, `provider`, `note`); the view of `--out` leaves
them out. An expected difference can name its `defect`, the open entry of
`RULE_DEFECTS.md`; detproof prints that key and does not judge it. A sidecar also holds the
decisions of a person about its entries: the `owner` of each waiver, of each budget that accepts noise and of each
expected difference, and the `expires` date of each waiver and each such budget.

The owner of this repository decided the owner and the dates on 2026-12-19: the owner
is `@vasquja` (the name of `.github/CODEOWNERS`), and a waiver or a budget holds for
12 months. detproof warns in the last 14 days before a date and fails the rule after
it, `score_benign.py` fails on a budget whose date has passed, and
`check_sufficiency.py` fails on a waiver whose date has passed. Before the dates pass, one pull request renews them, and the owner reviews each
entry there. `proof/` is not content for the merge policy: a change there needs the
owner.

The job `proof-sidecars` (a hard gate, in the workflow of the shadow run) runs:

```bash
python3 detections/detproof_view.py --check-proofs   # exit 1: a sidecar for no rule, an owner or a date is missing, an entry of `evidence` that the cloud validator cannot read
```

A sidecar is written by hand. The comment above an entry of `evidence` says why its
fixtures and its marker are what they are; no script writes the file again.

[`detproof_view.py`](detproof_view.py) `--out DIR` writes a detproof project to a new
folder: a copy of each rule, of its cases, of its proof sidecar and of the cloud
fixtures, the expanded benign corpus, and a `detproof.toml`.

```bash
pip install -r detections/requirements.txt -r detections/requirements-detproof.txt
python3 detections/detproof_view.py --out /tmp/view
detproof check --config /tmp/view/detproof.toml --report-json /tmp/detproof.json
python3 detections/detproof_view.py --compare /tmp/detproof.json   # exit 1 on a difference
```

`--compare` runs the gates of this repository and prints each rule and gate on which
the two disagree (pass, warn or fail). A disagreement is a finding about detproof or
about a gate here. Read it, and do not change a rule, a case or a sidecar to make
the two agree.

Limits of the shadow run:

- detproof does not know the waiver kind `compile_only`. No rule holds one today,
  and `--out` stops when a sidecar holds one.
- The comparison is one status for each rule and gate. It does not compare the text
  of a failure.
- The ratchet and the change proof, which need a base branch, are not compared. The
  benign gate is: on a pull request the view holds the base (`--out DIR --base TREE`),
  and a rule that raises more hits than there must fail on both sides. So must a stale
  `benign/scores.json`; the view holds it in the format of detproof.
- A budget that is raised in the same change as the noise gives a difference: the
  ratchet here fails each rise, so that a person merges by hand, and detproof takes
  the changed budget as the acceptance.
- detproof does not record who made a hit. A change that moves the actors of a rule
  and not its hits makes the snapshot stale here and not there.
- The live labs, the external records and the Kubernetes platform checks are not in
  detproof.
- detproof is pinned by commit in
  [`requirements-detproof.txt`](requirements-detproof.txt).

### The two benign gates on bad changes

The rules of this repository pass, so the shadow run shows that the two sides accept
the same rules. [`detproof_planted.py`](detproof_planted.py) shows what they reject,
for the benign gate (the first gate that goes: roadmap item T9, step 3):

```bash
python3 detections/detproof_planted.py   # exit 1 when a result is not the declared one
```

It scores a bad variant for each item and each `not` of each rule on both sides, and
compares the verdicts and the hits. Then it plants one bad change at a time (a noisy
rule, a budget that does not hold, a stale snapshot, a changed corpus) and runs the
commands of CI and `detproof check` on it. A plant that this repository rejects and
detproof accepts is in the table `OPEN` of the script, with its cause: that check is
lost when the benign gate here goes, unless its cause is dealt with first. The job
`detproof-planted` of the shadow workflow runs the script, and it fails no pull
request.

## Gate tests (the gates test themselves)

The checks in this directory, the validators and the lints decide if a detection
is done. A change to one of them can stop it from rejecting bad work, and the
check then still passes. [`tests/`](tests/README.md) holds a test suite for them:

- Each test puts one planted bad artifact (`tests/known_bad/`) in a throwaway copy
  of the repository and runs a gate there, with the command of its CI step. The
  gate must reject the artifact for the intended reason: a failure for another
  reason does not count.
- A control proves that the same gate accepts the unmodified copy.
- A **known gap** is an artifact that a gate should reject and does not reject
  today. Its test passes while the gap is open and fails when the gate starts to
  reject the artifact. `python3 detections/tests/gatelib.py --gaps` lists the
  known gaps, each with the roadmap item that closes it.

```bash
python3 -B detections/tests/gatelib.py --run                 # all tests, in parallel (about six to eight minutes on one runner)
python3 -B detections/tests/gatelib.py --run --shard 2/3     # one shard of three
```

The `gate-tests` job of `.github/workflows/detection-quality.yml` runs this command
on every pull request, as three legs on three runners: each leg runs one shard
(`--shard K/3`), and each test class is in one shard. When a change adds a check
to a gate, add a planted artifact that the new check must reject. [`tests/README.md`](tests/README.md)
tells you how to write a case. It also gives the rule for a known gap: the gap is
closed by a change to the gate, and never by deleting its case.

## Continuous validation (CI)

`.github/workflows/validate-detections.yml` runs this loop on every pull request,
on push to `main`, and weekly. A standard `ubuntu-latest` runner is a full VM, so
the audit subsystem is available to root. The job installs auditd and the Python
requirements, then runs the validator with `--require-audit`. It is strict: a
detection FAIL, a bad row of the `CONTROLS` table, a control on which its rule
fires, a vacuous control, a mutant or a re-run that is not held as declared or
that cannot be graded, or a rule with no built control fails the job; only a
probe-confirmed SKIP does not. On a public repository the run is free.

`.github/workflows/detection-quality.yml` runs the offline layers on every pull
request, on push to `main`, and weekly: `rule-cases`, `null-safety`
(`check_null_safety.py`), `representation-variants` (`check_variants.py`),
`check-sufficiency`,
`sufficiency-ratchet` (pull requests only), `benign-corpus`
(`score_benign.py --check --enforce`) and the shadow `benign-linux-live` capture.
It also runs `schedule-freshness` (not on push), which reads the Actions API; see
below. It also runs `provider-mappings` (not a required check; on a pull request only
when a rule, a sidecar, the pipelines or the harness change), which proves the
managed-cluster field mappings ([Provider field mappings](#provider-field-mappings-aks-gke-eks)).
Its `gate-tests` job (not a required check) runs the tests of the gates themselves
([Gate tests](#gate-tests-the-gates-test-themselves)).

The `platform-coverage` job of the same workflow runs
`python3 detections/k8s_policy_coverage.py --self-test --check`, then
`python3 detections/k8s_platforms_md.py --self-test` and `--check` (see
[Managed platforms: the audit-policy simulator](#managed-platforms-the-audit-policy-simulator)).
On a pull request it runs only when the pull request changes one of its inputs; it is
not a required check.

The `external-records` job of the same workflow runs
`python3 detections/check_external_records.py --lint` and then the report with
`--enforce` on every pull request, on push to `main` and weekly. A verdict fails it
(exit 1), and so does a structural fault or an origin that does not answer (exit 2).
It is not a required check yet: that is the owner's step (see
[External records](#external-records-splunkattack_data)).

**Weekly scheduled runs.** Each workflow file with a `schedule:` trigger (the
cron line is in the file) runs once a week, so CI proves a rule again when only
pySigma, the runner image or the kernel changed. GitHub can start a scheduled run
late (about 7 hours on 2026-10-19), drop it under high load, or not start it when
the workflow is disabled, and nothing fails when that happens. The
`schedule-freshness` job in `detection-quality.yml` checks for this. It finds the
workflow files with a `schedule:` trigger at run time (so a new scheduled
workflow is checked with no edit), and `.github/scripts/check_schedule_freshness.py`
reads the newest scheduled runs of each from the Actions API (the job has
`actions: read`):

- The scheduled and manual (`workflow_dispatch`) runs warn when the newest
  successful scheduled run is more than 8 days old, or when one red scheduled run
  (failure, cancelled, timed out) follows it. They fail at more than 15 days, at
  two red scheduled runs in a row, or when GitHub reports the workflow as
  disabled.
- A pull request only warns, with an annotation, for the same conditions.
- `detection-quality.yml` holds the check, and its other jobs run again in the
  same run. So its own red scheduled runs are not counted (two of them can come
  from this check), only the age of its newest scheduled run, and its scheduled
  run counts as fresh for itself. A manual run after a fix is not held by the red
  runs that the old cause made.
- Phase: all the weekly crons are on Monday morning. The crons of `lint-trr.yml`
  and the `validate-*.yml` workflows (06:11 to 06:43 UTC) come before the cron of
  `detection-quality.yml` (06:53 UTC). Their scheduled runs usually end in
  minutes, before it starts (on 2026-10-19 they ended 6 to 55 minutes before it).
  So the scheduled run sees ages of about 0, 7, 14 or 21 days. A red run counts as
  soon as it has ended: one red week warns, and two red weeks in a row fail. A run
  that GitHub drops (no run at all) shows only by age: one dropped week is not
  seen (7 days is ok), two in a row warn (a warning on a green run sends no
  notice), and three in a row fail. For a workflow whose cron is after 06:53 UTC,
  add 7 days. A pull request or a manual run at another time of the week sees
  other ages, and warns from day 8.
- A workflow with no successful scheduled run yet (a new one) only warns, also
  when its runs are red. It is new while its oldest scheduled run is 15 days old
  or less. With no scheduled run at all, or when GitHub does not list it as a
  workflow, it is new while `main` has no such file, or the version on `main` has
  no schedule trigger, or has had it, unchanged, for 15 days or less. After that,
  it fails: the schedule never started, or never passed.
- A schedule must run at least once a week (the day-of-month and month fields of
  one cron entry are `*`). Another schedule stops the job (exit 2), so that a human
  picks thresholds for it first.
- An API error that a re-run can clear (a rate limit, or a 5xx, a 429, a network
  error or a truncated answer on all its attempts, up to 4; or a request that the
  time budget below stops) fails the scheduled and manual runs (exit 2), and only
  warns on a pull request. Any other API error (for example a 403 or a 404, which
  is a fault in the token or its permissions) or an answer of the wrong shape
  fails every run, also on a pull request. An error on one workflow does not stop
  the check of the others. `--self-test` proves the grading on constructed API
  answers in the same job.
- A slow API outage ends as API errors, not at the job's `timeout-minutes` (which
  would end the step with no report). An attempt waits at most 15 seconds. After
  one request fails on all its attempts, each later request gets one attempt. The
  reads stop 240 seconds after the first one (`--api-budget`), and a request that
  this budget stops is an API error that a re-run can clear. Each workflow still
  gets its own row, written as soon as it is graded. With 8 scheduled workflows
  and no answer at all, the reads end after about 215 seconds.

In a public repository, GitHub disables the scheduled workflows after 60 days
without repository activity. That also disables `detection-quality.yml`, so this
job cannot report it: a pull request then gets no check from these workflows.
When a human enables the workflows again, the next run names each workflow that
is still disabled. A failed scheduled run opens no issue; GitHub sends its notice
to the user who last changed the cron line.

The three Kubernetes workflows (`validate-k8s-detections.yml`,
`validate-staticpod-detections.yml` and `validate-apiserver-detections.yml`) run their
loops on a kind cluster. They pin kind, the kindest/node image (by digest) and kubectl,
check the sha256 of both binaries, and fail when the cluster's server version differs
from the pin. The pin moves every quarter, and before the pinned minor reaches end of
life; the `env` block of each workflow says how.

Before the first lab pod is created, each job pulls its lab images (`LAB_IMAGES`)
inside each node of the cluster: `docker exec <node> crictl pull <image>`, with three
attempts for each image and node. `crictl` is in the kind node image, and it puts the
image in the store that the kubelet reads. When the last attempt fails, the step fails
and names the image and the node. Thus a slow registry fails the job at that step. The
later steps still run, so the job keeps its logs. The jobs do not use
`kind load docker-image`.
That command fails on a multi-platform tag (`ctr: content digest sha256:...: not found`)
when Docker on the runner uses the containerd image store, which is the default of a
new installation of Docker Engine 29
([kind issue 3795](https://github.com/kubernetes-sigs/kind/issues/3795)). The jobs
run on `ubuntu-latest`. On 2026-11-13 that label gave the `ubuntu-26.04` runner image
(Docker Engine 29.4.2), and a `validate-k8s` run failed at `kind load`; the
`ubuntu-24.04` image before it had Docker Engine 28.0.4.

`.github/workflows/k8s-version-matrix.yml` runs the three Kubernetes workflows every
week on the minors beside the pin: v1.35.8 and v1.37.0, the newest kindest/node images
of those minors that kind v0.33.0 publishes. (v1.34 is not in the matrix: it reaches end
of life on 2026-10-27.) Each leg dispatches one workflow with the `workflow_dispatch`
inputs `node_image`, `kubectl_version`, `kubectl_sha256` and `label`, finds its run by
the label in the run name, and waits for it. The steps stay in one file, and the job and
check names do not change. A red leg only alerts: the matrix is not a required check,
and it blocks nothing. It runs on `main` only, because a child run reports its checks on
the head commit of its ref. Empty inputs, and every push, pull request and schedule run,
use the pins. On `main`, a red leg shows a red `validate-*` check on main's head commit,
which gates no pull request. The `validate-apiserver-detections` badge in the top-level
README shows only the schedule runs (`?event=schedule`: the weekly run on the pin), so
a leg does not change it. That weekly run also runs the non-required
`validate-apiserver-recommended` job ([below](#recommended-production-audit-policy)), so
a failure of that job alone turns the badge red, and `check_schedule_freshness.py` red
after two such weeks. A cancelled leg also cancels its run, when it has found that run.

### Kubernetes version notes

These upstream changes can move the rules' inputs or the emulations when the cluster
moves from the old pin (v1.32.2, kind v0.27.0) to v1.35, v1.36 (the pin) or v1.37. Each
item names its source at the tag. Each rule claim was checked with `sigma_eval.py` on
constructed events.

- **Impersonation (TRR9009).** The audit Event has
  `authenticationMetadata.impersonationConstraint` from v1.35
  ([audit/v1/types.go v1.35.8 L93-95, L148-153](https://github.com/kubernetes/kubernetes/blob/v1.35.8/staging/src/k8s.io/apiserver/pkg/apis/audit/v1/types.go#L93-L95)).
  ConstrainedImpersonation is alpha (off) in v1.35 and beta (on) from v1.36
  ([apiserver kube_features.go v1.37.0 L367-370](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/features/kube_features.go#L367-L370)),
  so a refusal on the v1.35 leg has the legacy message. `k8s_impersonation.yml` matches
  the legacy and the constrained refusal messages. No rule or validator gate reads
  `authenticationMetadata`, and the TRR9009 gate keys on `impersonatedUser`. The
  constrained refusal cases are built from source, not recorded live (the emulation
  runs no probe by a caller without the impersonate verb).
- **Watch-list reads (TRR9006).** client-go WatchListClient is on from v1.35
  ([known_features.go v1.37.0 L141-144](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/client-go/features/known_features.go#L141-L144);
  off at v1.32.2 L76). An informer then opens one watch with `sendInitialEvents=true`
  instead of a list and a watch
  ([reflector.go v1.37.0 L361, L475-483](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/client-go/tools/cache/reflector.go#L361)),
  so controller Secret reads move from `list` to `watch`. `k8s_secret_access.yml`
  matches get, list and watch.
- **kubectl debug profile (TRR9002, TRR9007).** From kubectl v1.36, `kubectl debug`
  uses the `general` profile when `--profile` is not given
  ([debug.go v1.36.4 L216](https://github.com/kubernetes/kubernetes/blob/v1.36.4/staging/src/k8s.io/kubectl/pkg/cmd/debug/debug.go#L216);
  `legacy` at v1.35.8 L217). The general profile adds SYS_PTRACE to the debug container
  in both pod forms: the ephemeral container of `kubectl debug <pod>`, a
  `pods/ephemeralcontainers` patch
  ([profiles.go v1.36.4 L214-215, L419-427](https://github.com/kubernetes/kubernetes/blob/v1.36.4/staging/src/k8s.io/kubectl/pkg/cmd/debug/profiles.go#L214-L215)),
  and the copy of `kubectl debug <pod> --copy-to=<new>`, a `pods` create (same file,
  L206-212; the copy also shares the process namespace). The legacy profile adds no
  capability in either form (profiles.go v1.35.8 L181-186). So the pinned kubectl
  (v1.36.4) already adds SYS_PTRACE. Every default `kubectl debug` of a pod from kubectl
  v1.36 or later matches `k8s_podspec_host_access.yml` (T1611, level high) where its
  write is logged at Request: the patch where a policy logs `pods/ephemeralcontainers`
  at Request, and the copy wherever `pods` creates are logged at Request (the API
  server lab policy logs both). The TRR9002 lab logs both at Metadata, and no step in
  the API server lab runs `kubectl debug`, so CI does not see this. Whether a default
  `kubectl debug` must be a high T1611 alert is an open human decision
  ([RULE_DEFECTS K34](RULE_DEFECTS.md#k34-k8s_podspec_host_access-a-default-kubectl-debug-from-kubectl-v136-adds-sys_ptrace));
  the rules do not change here.
- **Cgroup v1 (all labs).** The kubelet defaults `failCgroupV1` to true from v1.35
  ([v1beta1/defaults.go v1.35.8 L292-294](https://github.com/kubernetes/kubernetes/blob/v1.35.8/pkg/kubelet/apis/config/v1beta1/defaults.go#L292-L294);
  false at v1.32.2 L289-291), and kind does not set it. A local lab on a cgroup v1 host
  does not start. The CI runners start the v1.36.4 cluster, so they are not on cgroup v1.
- **kubeadm config (all labs).** kind v0.33.0 renders kubeadm v1beta4 for v1.36 and
  later, and v1beta3 below
  ([kubeadm/config.go L673-679](https://github.com/kubernetes-sigs/kind/blob/v0.33.0/pkg/cluster/internal/kubeadm/config.go#L673-L679)).
  The `extraArgs` map in `k8s/kind-*.yaml` is native to v1beta3, and kind converts it to
  the v1beta4 list because the patch sets no `apiVersion`
  ([patch/kubeadm_merge.go L96-104](https://github.com/kubernetes-sigs/kind/blob/v0.33.0/pkg/internal/patch/kubeadm_merge.go#L96-L104)).
  So the audit flags render on every leg (the v1.36.4 run shows all four `--audit-`
  flags).
- **Node image (all labs).** The kind v0.33.0 base image is Debian 13 (trixie) with
  containerd v2.3.4, runc v1.4.3 and crictl v1.36.0; kind v0.27.0 had Debian 12,
  containerd v2.0.2 and crictl v1.32.0
  ([images/base/Dockerfile v0.33.0 L23, L127, L145, L160](https://github.com/kubernetes-sigs/kind/blob/v0.33.0/images/base/Dockerfile#L23);
  v0.27.0 L23, L125, L158).
  All three legs use images of kind v0.33.0, so the node runtime is not what differs
  between them.
- **Exec, attach and port-forward (TRR9002, TRR9026).** kubectl v1.37.0 keeps both
  transport switches, `KUBECTL_REMOTE_COMMAND_WEBSOCKETS` and
  `KUBECTL_PORT_FORWARD_WEBSOCKETS`
  ([cmd/util/helpers.go v1.37.0 L445-446](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/kubectl/pkg/cmd/util/helpers.go#L445-L446)).
  The server's PortForwardWebsockets is beta and on
  ([kube_features.go v1.37.0 L2010-2013](https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/features/kube_features.go#L2010-L2013)),
  and AuthorizePodWebsocketUpgradeCreatePermission is on from v1.35 (same file,
  L1370-1372). `kubectl apply` stays client-side by default (`--server-side` false,
  helpers.go v1.37.0 L512), so an apply of a new object is still a `create`.
- **MutatingAdmissionPolicy (TRR9008, TRR9025).** It is GA and on from v1.36, and beta
  and off in v1.35
  ([apiserver kube_features.go v1.36.4 L443-447](https://github.com/kubernetes/kubernetes/blob/v1.36.4/staging/src/k8s.io/apiserver/pkg/features/kube_features.go#L443-L447)).
  The API server lab policy (`k8s/audit-policy-apiserver.yaml`) has no row for
  `mutatingadmissionpolicies` or `mutatingadmissionpolicybindings`, so their writes fall
  to its Metadata catch-all. `k8s_admission_webhook_created.yml` (create) and
  `k8s_admission_webhook_disabled.yml` (delete, deletecollection, update, patch) key on
  the `admissionregistration.k8s.io` group and the verb, so they match these writes. At
  Metadata a delete has no DeleteOptions body, so the delete dry-run filter of
  `k8s_admission_webhook_disabled.yml` cannot see one, and a server-side dry-run delete
  of a MutatingAdmissionPolicy or its binding also fires
  ([RULE_DEFECTS K35](RULE_DEFECTS.md#k35-api-server-lab-policy-mutatingadmissionpolicy-deletes-at-metadata-hide-a-dry-run)).
  No grader reads a policy body, and no emulation creates one.
- **userAgent.** client-go builds it as `<command>/<version> (<os>/<arch>)
  kubernetes/<commit>`
  ([rest/config.go v1.37.0 L527-530](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/client-go/rest/config.go#L527-L530)),
  so it carries the kubectl and component versions of each leg. No Kubernetes rule and
  no validator gate keys on `userAgent`.
- **Bootstrap objects (shadow slice).** Some bootstrap controller roles exist only when a
  feature gate of that minor is on. For example, the
  `system:controller:device-taint-eviction-controller` role needs DRADeviceTaints
  ([bootstrappolicy/controller_policy.go v1.36.4 L227, L251](https://github.com/kubernetes/kubernetes/blob/v1.36.4/plugin/pkg/auth/authorizer/rbac/bootstrappolicy/controller_policy.go#L227)),
  which is off in v1.35 and on from v1.36
  ([kube_features.go v1.36.4 L1369-1372](https://github.com/kubernetes/kubernetes/blob/v1.36.4/pkg/features/kube_features.go#L1369-L1372);
  v1.35.8 L1244-1246). So the role exists on the pin and on the v1.37 leg, but not on
  the v1.35 leg, and the shadow benign counts of the live slice can differ per leg. Compare a
  leg only with earlier runs of the same leg.

## Manual run

```
sudo auditctl -R detections/audit/atomic.rules   # load (root)
# ... run an atomic from atomics/<TECH>/ ...
sudo grep 'key="det-eng"' /var/log/audit/audit.log   # read the telemetry
# or, where ausearch resolves its log path:
sudo ausearch -if /var/log/audit/audit.log -k det-eng -i
```

Note: the validator reads `/var/log/audit/audit.log` directly instead of
calling `ausearch`. On some hosts (GitHub-hosted runners among them)
`ausearch` resolves its default log path to nothing and reports no matches
even though the records are present in the file.

Note on auditd 4 (Ubuntu 26.04): `sudo systemctl start auditd` also starts the
oneshot unit `audit-rules.service` and does not wait for it, and the rule file that
the unit loads starts with `-D`. So a rule that you add or load immediately after
the start can be deleted some milliseconds later: `auditctl -l` showed it, and the
log then holds no record. The rule file also sets the backlog limit (`-b 8192`), the
failure mode and the backlog wait time, so a setting that you change immediately
after the start is set back too. Run `sudo systemctl start audit-rules.service`
before you add a rule or change a setting (it returns when the unit has ended; it
needs `sudo`). The workflows that start auditd do this; auditd 3 has no such unit.

## Kubernetes detections (TRR9002)

The Kubernetes rules (`sigma/T1609/`) key on the API server **audit log**, not
on syscalls, so they have their own layer stack and validator:

1. **Emulation** (`atomics/T1609/`) — `emulate.sh` runs the benign command `id`
   through each control path (exec, attach, ephemeral container, and a POST to
   the kubelet `/run` through the node proxy), makes one read-only direct kubelet
   call, and reads the kubelet pod lists through the node proxy as a temporary
   service account (Procedure F). Each procedure's action must succeed or the
   step fails, naming the procedure; the run appends one ledger line per
   procedure (`$DETENG_LEDGER`: its time window and exit status).
2. **Audit policy** (`k8s/audit-policy.yaml`) — makes the telemetry exist. A
   default cluster writes no audit log, so a rule has nothing to match. The
   `k8s/kind-audit-cluster.yaml` config mounts it into a `kind` cluster.
3. **Sigma rule** (`sigma/T1609/`) — what to look for in the audit events.

Validate the loop (emulate -> audit -> rule fires):

```
# Compile the rules only — no cluster needed:
python3 detections/validate_k8s_detections.py --dry-run

# Full run against an audit log you collected from the cluster, with the
# emulation ledger (bind each procedure gate to its window and exit status):
python3 detections/validate_k8s_detections.py \
  --audit-log /tmp/kube-apiserver-audit.log --ledger /tmp/emulation-ledger.jsonl

# Negative control, on a log collected BEFORE the emulation ran (the log must be
# given, must exist and must hold an audit event):
python3 detections/validate_k8s_detections.py \
  --audit-log /tmp/pre-emulation-audit.log --expect-miss
```

The audit log is flattened to the dotted field names the rules use
(`objectRef.resource`, `user.username`, ...) and each rule runs through the
same pySigma backend as the auditd rules. Each MANIFEST entry carries one gate
per procedure (and per variant), and the entry passes only when every gate
matches a record of its own: A over WebSocket (`pods/exec`, verb `get`, code
101) and A over SPDY (`pods/exec`, verb `create`, code 101), B (`pods/attach`,
`container=app`, code 101), the attach step of C (`pods/attach`,
`container=trr9002-debug-attach`, code 101), C (`pods/ephemeralcontainers`, code
200), D (`nodes/proxy`, verb `create`, the `/proxy/run/` path, code 200) and the
two Procedure F reads (`nodes/proxy` get of `/runningpods/` and `/pods` by the
`trr9002-node-reader` service account, code 200). With `--ledger`, a gate also
needs its record inside the procedure's time window and the procedure to have
exited as expected, which tells apart procedures of the same shape and fails a
procedure that did not run. Procedure E (the direct kubelet call) is the
documented gap: with `--ledger` the validator asserts it ran and that no TRR9002
rule matches any audit event inside E's window. `validate_k8s_detections.py`
exposes a module-level `PROCEDURES` map — `(TRR id, letter)` to the rule files
that gate that procedure — which `research/tools/coverage_report.py` reads to
mark a procedure Proven only with a per-procedure gate.

**The list-as-JSON-text contract.** The API server audit log holds lists as JSON
arrays (`requestObject.rules`, `requestObject.webhooks`, `requestObject.spec.containers`),
and it holds the `requestObject` of a JSON patch as the raw operation array. The
validators flatten every list to its JSON text (`sigma_eval.flatten`), and many
Kubernetes rules match that text with `|contains` or `|re`: for example
`requestObject.spec.*containers|re` (T1611), `requestObject.rules|re` (T1098.006),
`requestObject.webhooks|contains` (T1546) and `requestObject|re` in the JSON-patch
branches of the T1546, T1611 and T1685 rules. A SIEM pipeline must index each such
field, and the `requestObject` of a JSON patch, as that JSON text, as the cloud rules
require for their nested lists (see [External cloud detections](#external-cloud-detections-aws-azure-gcp)).
Elastic's Kubernetes audit integration does not meet this contract: it maps
`requestObject.rules` as `nested`, and its ingest pipeline removes
`requestObject.metadata`, so the T1611 confinement rule's pod-annotation branches
(`sel_pod_annotation`, and `sel_last_applied` on kubectl's
`last-applied-configuration`) cannot match there (elastic/integrations `packages/kubernetes/data_stream/audit_logs`,
`fields/fields.yml` and `elasticsearch/ingest_pipeline/default.yml`).

`.github/workflows/validate-k8s-detections.yml` runs the whole loop on a `kind`
cluster for every change to the TRR9002 files, strict: a rule that does not
fire fails the job, because the `kind` emulation is deterministic. It also
captures the audit log before the emulation and runs the validator on it with
`--expect-miss`, so a pass that does not depend on the emulation fails the job. A
negative control that read no record fails the job too (see
[below](#a-negative-control-must-read-a-record)).
`validate_staticpod_detections.py` and
`.github/workflows/validate-staticpod-detections.yml` do the same for TRR9003
(T1543.005), where the gate matters most: the validator match-gates three rules,
and two of them (the CRI rule and the mirror-pod rule) also match the
control-plane static pods every node starts, so only the emulation's own pods
count. Those two rules gate the injected static pod *and* the invalid-namespace
evasion variant — the CRI rule on both running sandboxes, the mirror-pod rule on
the stored mirror (code 2xx) and on the refused mirror-create attempt (code 404).
The third, the file-event rule, is gated on the marked writer's manifest write
(see [Node file-event sensor](#node-file-event-sensor-trr9003-strategy-3-trr9006-strategy-3)).
Its emulation writes the same per-procedure ledger (`A`, `GAP`, `B`); with
`--ledger` a CRI sandbox is bound to its window by `createdAt`, an audit event by
`requestReceivedTimestamp`, and a node file event by `Timestamp`. It also exposes
a `PROCEDURES` map for the coverage report. Procedure B runs live when
`TRR9003_RECONFIGURE=1` (CI, on a worker node): it points the worker kubelet at a
`staticPodURL` served from the runner on the kind bridge gateway, so the CRI and
mirror-pod rules gate B too — the CRI rule on the URL static pod's
`config.source=http` sandbox (`trr9003-url-<worker>` in `default`) and the
mirror-pod rule on its mirror create by `system:node:<worker>` (the kubelet posts a
mirror pod for a URL static pod, since `IsStaticPod` is true for any non-API
source). B writes no manifest file, so the file-event rule does not gate it. The
worker is `TRR9003_WORKER` (default `trr9003-worker`). Without the flag B stays a
read-only demonstration with no telemetry: its ledger row says
`"mode":"read-only"`, and a strict run misses B's gates and names the flag.

### A negative control must read a record

A negative control that read no record cannot fail, so it proves nothing. With
`--expect-miss`, each of the three Kubernetes validators
(`validate_k8s_detections.py`, `validate_staticpod_detections.py`,
`validate_apiserver_detections.py`) exits 1 in these conditions:

- **A log is not given.** In this mode `--audit-log` has no default (the default of a
  strict run, `/tmp/kube-apiserver-audit.log`, is the log of a live run, which holds
  the emulation), and an empty value of it (`--audit-log ''`) counts as a log that is
  not given. The static pod and API server validators also need `--cri-log` and
  `--file-log`.
- **A log does not exist.**
- **A log holds no record.** A record is what the reader of the validator returns,
  which is what the rules are run on (see [A record of each log](#a-record-of-each-log)).
  The `Loaded N ...` line prints the number. A sandbox of a CRI log counts once: a
  sandbox whose `id` the log held before is not counted again. For an audit log, and
  for each log of the API server validator, the message gives the number of lines
  that are not blank. Thus a capture
  that recorded nothing (0 lines) is told from a capture that did not parse (N
  lines). For its CRI log and its file log, the static pod validator gives the number
  of records, and not the number of lines. For a CRI log, N lines with 0 records is
  also a capture of snapshots that parsed and hold no sandbox (`{"items": []}`).

What each validator prints:

| Validator | A log without a record | A log that is not given or does not exist |
|-----------|------------------------|-------------------------------------------|
| `validate_k8s_detections.py` | `NEGATIVE CONTROL FAILED: the pre-emulation audit log <path> holds no audit event (0 records read from N non-blank line(s))`. No rule is judged. | `ERROR: no pre-emulation audit log was given (--audit-log)`, or `ERROR: the pre-emulation audit log <path> was not found`. |
| `validate_staticpod_detections.py` | `CONTROL FAILED: no audit event in the pre-emulation audit log <path> ...`, then `FAILED: N control(s) failed.` The CRI control and the file control fail a CRI log without an API-scheduled sandbox and a file log without a `kubeadm` write, so they fail an empty CRI or file log. The `CONTROL FAILED` line of each names the log and the number of records that it holds: `(the CRI log <path> holds N pod sandbox(es))`, `(the file log <path> holds N file event(s))`. | A `CONTROL FAILED` line for each log that is not given, and for an audit log that does not exist. A CRI or file log that is given and does not exist is an `ERROR`. |
| `validate_apiserver_detections.py` | One `NEGATIVE CONTROL FAILED: the pre-emulation <log> <path> holds no <record> ...` line for each of the audit log, the CRI log and the file log. | One `NEGATIVE CONTROL FAILED` line for each log that is not given, and for an audit log that does not exist. A CRI or file log that is given and does not exist is an `ERROR`. |

The file log of the API server lab is the audit trail of one watched token file, and
a healthy capture can hold no read of that file before the emulation. So the capture
step of `validate-apiserver-detections.yml` also converts the canary read of the file
sensor step (audit key `k8s_node_canary`): a read of the public `ca.crt` beside the
token. Such a record is a near-miss of the token rule: it is under
`kubernetes.io~projected/`, and its name does not end in `/token`. The gate tests run
the converter lines of the capture step on a constructed audit event. Its SYSCALL
record holds the key that the file sensor step gives to its canary watch, so a
capture step that converts another key fails the tests. Only the kind job shows the
records that the runner's auditd writes.

The checks count records. They do not grade them: how near the records of a live
capture are to a rule is not a claim of the Kubernetes negative control. The
near-miss of each rule is proven by its rule cases (item 3 of the definition of
done). The static pod validator does not require a mirror-pod create of the
control-plane baseline in the audit log.

The verdict and the exit code of a strict run are not changed, and a strict run needs
no more logs than before. Without `--audit-log` it reads
`/tmp/kube-apiserver-audit.log`; a rule whose log is not given is skipped, and a run
that finds no log at all prints `SKIP` and exits 0. That is for a local run without a
cluster: CI gives each log. An empty value (`--audit-log ''`) is not a run without the
option. As before, it is a log that does not exist: the run prints
`Audit log not found:` with no path after it, and it does not read the default log.
One text of a strict run is changed: the two `CONTROL FAILED` lines of the static pod
validator (a CRI log without an API-scheduled sandbox, a file log without a `kubeadm`
write) name the log and the number of its records in a strict run too.

### A record of each log

The three Kubernetes validators read their logs with one reader (`read_log()`). Its
text is the same in each validator, and the gate tests compare the three texts. Only
its table `RECORDS` differs: it holds the logs of the validator. A record of each log
is the smallest identity that the code that reads the log needs:

| Log | A record | Not a record (examples) |
|-----|----------|-------------------------|
| audit log | A JSON object with `"kind": "Event"` and an `apiVersion` of the group `audit.k8s.io` (`audit.k8s.io/v1`). The API server writes both in each event. | `{}`; a core Event of `kubectl get events -o json` (`apiVersion` `v1` or `events.k8s.io/v1`); an audit `EventList` (the batch of the webhook backend). |
| CRI log | A pod sandbox: a JSON object with a string `id` that is not empty, and a `metadata` object with a string `name` that is not empty. A line is one snapshot of `crictl pods -o json` (`{"items": [...]}`, each item a sandbox), or one sandbox. A sandbox counts once, at the first line that holds its `id`. `{"items": []}` is a snapshot without a sandbox. | `{}`; a snapshot whose `items` is not a list (`{"items": null}`, `{"items": {}}`); an item without an `id` or without `metadata.name`. |
| file log | A file event: a JSON object with a `TargetFilename` and an `Image`, strings that are not empty. `k8s/auditd_file_events.py` writes both in each event. | `{}`. |

A blank line, and a line that a capture cut, are no record and no problem. CI copies
each log with `cat` while its writer adds one line for each record (the CRI sensor
`k8s/cri-pod-sensor.sh` writes one snapshot on each line), and the writer writes the
line feed of a line last. So a capture can cut only the last line of a log, the cut
removes the end of that line, and its line feed is not there. (The static pod job
joins the copies of the CRI sensor logs of its two nodes. It keeps only the complete
lines of each copy, so the cut line of the first copy is not before other lines.) The
reader skips a line that json refuses only when it is the last line of the log, has no
line end (a line feed, or a carriage return alone: the reader ends a line at both),
and its text without the white space at its start (as `json` reads a record) is cut
JSON (`cut_line()`). Cut JSON is the start of one
JSON object without its end: `sigma_eval.cut_json()` writes the text that closes the
open string, number, literal and containers, and `json` must then read one object.
So a cut inside an escape (`\u0026`, which Go writes for `&` in an audit event), a
number, a literal or a key is a cut, and a complete record with more text after it
on its line is not. The end of the line stays as the log holds it: outside a string, a
word or a number before a blank (`{"a": tru `, `{"a": 1. `) and white space that JSON
does not have (a raw VT, FF, NEL or U+00A0) are no cut. Inside an open string, each
character that a JSON string holds is a cut (NEL and U+00A0 too), and a raw control
character (U+0000 to U+001F) is not. `NaN`, `Infinity` and `-Infinity` are not JSON
(Python's `json` reads them), so a line that holds one is no cut. A cut that splits a
character of UTF-8 at the end of the line is a cut too (`sigma_eval.utf8_cut()`): the start of a character (a lead byte `C2` to
`F4` with fewer continuation bytes than it needs) at the very end is dropped before
the test. A cut line of a CRI log is one snapshot, and it can hold complete sandboxes
before the cut: the reader does not read them (the sensor writes a snapshot each
second, so the next snapshot holds them). Each other line, or item of a snapshot, that is not a record is a problem:

- a line that is not JSON (the message gives the error of `json` and its character
  in the line, which counts the blanks before the text): NUL bytes (a `copytruncate`
  rotation of a log leaves them) or U+200B in a record, a record with more text after
  it on its line, or a cut line before other lines or with a line end. For a line
  that starts with `{` the message adds that a capture can cut only the last line of
  a log, and that a cut line has no line feed; for the last line without a line end,
  that the line is not the start of one JSON object, so a capture did not cut it;
- JSON that is not an object (`[]`, `"text"`, `1`, `true`, `null`);
- a JSON object that is not a record of the log;
- a snapshot whose `items` is not a list;
- bytes that are not UTF-8 (the message names the first such byte and its character
  in the line);
- the byte order mark of UTF-8 (`EF BB BF`) at the start of a line (json refuses such
  a line, and the message names the mark: two logs joined hold the mark at the start
  of a later line);
- JSON that the validator cannot read: nesting that is too deep (a `RecursionError`),
  or a number with more digits than Python reads (a `ValueError`);
- an object that holds one key two times (`json` keeps only the last value, so an
  event of the emulation could hide under a second value of its key);
- a record that one event table cannot hold: two keys of the record that give one
  field (`{"objectRef.subresource": "exec", "objectRef": {"subresource": "log"}}`:
  `flatten()` keeps only one value, so a record on which a rule fires could hide
  under the other key), two keys of the record that differ only
  in the letter case of their ASCII letters (a ConfigMap whose `data` holds `key` and
  `KEY`), a key that SQLite reads as `rowid` or `_rowid`, a key with a NUL or a lone
  surrogate, or a value that SQLite does not hold as it is (an integer outside 64
  bits, `NaN` or `Infinity`, a text with a lone surrogate, which the JSON escape
  `\ud800` gives). The test is the test of the table of `sigma_eval.py` (see "Field names" in
  [`SEMANTICS.md`](SEMANTICS.md#2-the-record)). Two records of a log whose keys differ
  only in letter case are no problem: their keys share one column, and the validator
  judges each rule.

A problem fails each run that reads the log: a strict run, `--report` and
`--expect-miss`. The validator reads its logs, prints one `ERROR` line for each
problem after the `Loaded` line of the log, and judges no rule:

```text
Loaded 2 audit event(s) from /tmp/pre-emulation-audit.log
ERROR: the audit log /tmp/pre-emulation-audit.log, line 3: JSON that is not an object (a list)
Loaded 3 pod sandbox(es) from /tmp/pre-emulation-cri.jsonl
ERROR: the CRI log /tmp/pre-emulation-cri.jsonl, line 4, item 1 of the snapshot: a JSON object that is not a pod sandbox (a sandbox has an "id" and a "metadata" object with a "name")

FAILED: 2 line(s) of the logs are not records of their log (see the ERROR lines above). No rule is judged on a log that holds such a line.
```

Lines, items and characters count from 1. A log gets at most 10 `ERROR` lines of
problems, and one more line gives the number of its other problems. The `Loaded`
line counts the records only. With `--expect-miss`, the lines of the negative control
that fail (a log that is not given, was not found or holds no record) come before the
`FAILED` line, and the `--json` control of the pre-emulation logs says `FAILED`. For a
CRI log or a file log of the static pod validator that holds no record, that line is
the `CONTROL FAILED` line of its CRI control or file control: the run stops before
those controls. The
`--json` report gets `log_problems` (one entry for each log that has a problem, with
the same limit) only then, so the report of a healthy run does not change.

A log that is a directory, or that the run cannot open, is an `ERROR` that ends the
run with exit 1 at once (`ERROR: the audit log <path> is a directory, not a file.`).
It is not a log that was not found: a strict run does not print `SKIP` for it.

Only the kind jobs show that each line of a real capture is a record by these
definitions: the log of a healthy job holds no `ERROR` line of the reader.

Not covered: one audit event of a log at level `RequestResponse` can hold keys that
differ only in letter case (a ConfigMap whose `data` holds `key` and `KEY`), and the
API server accepts it. The reader names such a line as a problem, because the event
table of the offline oracle cannot hold it, and the run judges no rule. Only a store
that keeps the letter case of a field name holds such an event. Also not covered: the
procedure gates of the validators are Python, and read a key only as the API server
writes it (`verb`). A record that spells it `Verb` matches a rule (SQLite reads the
key as the field) and no gate, so the run calls the match unrelated, also with
`--expect-miss`. The API server writes no such key.

### Node runtime sensor (TRR9003 Strategy 1)

A static pod never passes through the API server, and the invalid-namespace
variant leaves no pod object at all, so the chokepoint rule
(`sigma/T1543.005/k8s_cri_static_pod_start.yml`) reads the node's container
runtime instead: a pod sandbox whose `kubernetes.io/config.source` annotation is
`file` or `http`, which the kubelet sets itself on every pod it runs (`api` for
a scheduled pod).

- **Log source.** Sigma has none for this, so the rule declares
  `product: kubernetes`, `service: cri`: one record per pod sandbox with the CRI
  `PodSandbox` fields, flattened to dotted names (`metadata.name`,
  `metadata.namespace`, `state`, `labels.*`,
  `annotations.kubernetes.io/config.source`, ...). A runtime security or EDR
  agent with container context reports these when a sandbox starts; map its
  field names to these.
- **Lab sensor.** `k8s/cri-pod-sensor.sh` polls `crictl pods -o json` on each
  node (the control plane, and the worker where Procedure B runs; CI joins the two
  logs) and appends one snapshot per line; the validator keeps each sandbox's
  first sighting. It is a stand-in for a real agent, good enough to prove the
  rule on real runtime data.
- **Validation.** The CRI rule must match the injected static pod, the
  invalid-namespace pod and, when Procedure B runs live, the URL static pod
  (`config.source=http` on the worker), and must match none of the API-scheduled
  sandboxes in the same log; the file-event rule must match the marked writer and
  none of `kubeadm`'s control-plane manifest writes:

```
python3 detections/validate_staticpod_detections.py \
  --audit-log /tmp/kube-apiserver-audit.log --cri-log /tmp/cri-pods.jsonl \
  --file-log /tmp/node-file-events.jsonl --ledger /tmp/emulation-ledger.jsonl
```

### Node file-event sensor (TRR9003 Strategy 3, TRR9006 Strategy 3)

Two node rules read Sigma's `linux` / `file_event` log (`TargetFilename`, `Image`,
`ProcessId`): `sigma/T1543.005/linux_static_pod_manifest_write.yml` (a write in the
static-pod directory) and `sigma/T1552.007/linux_k8s_sa_token_read.yml` (a read of a
projected service-account token). The two validators read this log as the `file`
source (`--file-log`), and each gates its rule on one marked emulation record (C2-7).

- **Lab sensor.** The runner's auditd. A kind node is a container on the runner's
  kernel, and audit is not namespaced, so the runner's auditd records the node's
  syscalls. `k8s/auditd_file_events.py` converts the SYSCALL, PATH and CWD records of
  the watch key `k8s_node_file` to `file_event` JSON lines (with `EventType` and
  `Timestamp`). The `exe` and the PATH `name` are the paths that the node process
  saw, so they are the values the rules read. A relative name of a `*at` syscall
  with a real directory fd cannot be placed; the converter skips it and counts it
  on stderr. Each run that read its log also prints one summary line on stderr: the
  raw log, the audit records and the events that it read, the events with the key,
  the file events that it wrote and the PATH items that it skipped. Thus the log of
  a capture step shows why a file log is empty. stdout holds only the JSON lines. A
  run that cannot open its log (a path that does not exist, a directory) ends with
  a traceback and prints no summary line. Each workflow step that runs the converter
  first makes the raw log with `tee`, so the file is there.
  Each lab adds its watch in the step that starts auditd, after the wait
  for `audit-rules.service` (auditd 4; see the note in [Manual run](#manual-run)).
  The static-pod lab also prints an `::error` line when the rule of the sensor is
  not in the list of `auditctl -l` before or after the emulation.
- **Static-pod directory (TRR9003).** `k8s/kind-staticpod-cluster.yaml` bind-mounts
  `.kind/trr9003-manifests` in the checkout (a relative path, which kind resolves
  against the working directory, as it does the audit policy) at the node's
  `/etc/kubernetes/manifests`. The bind source is not in `/tmp`: the kubelet runs
  every manifest in it on a privileged node, so a local user who makes a shared path
  first controls the node and the host. The workflow makes the directory, then adds
  a write watch on its absolute path
  (`-F dir=${GITHUB_WORKSPACE}/.kind/trr9003-manifests -F perm=wa`)
  before it creates the cluster, so the log holds `kubeadm`'s own control-plane
  manifest writes as well as the emulation's. Procedure A writes its manifest
  through a marked copy of tee (`/usr/local/bin/trr9003-tee`; a kind node's `/tmp`
  is a noexec tmpfs, so a copy there cannot run). The validator gates the rule on
  that write. A false-positive control requires that the rule matches none of
  `kubeadm`'s writes, and that the log holds some, so the control is not vacuous.
- **Projected token (TRR9006).** The token is on a tmpfs that the kubelet mounts
  inside the node's own mount namespace. A directory-tree watch added from the
  runner (`-w DIR` and `-F dir=DIR` make the same recursive rule) tags only the
  mounts that the runner's namespace sees, so it does not record that read. The
  workflow pins one token file of the node's kube-proxy pod, adds a per-file read
  watch through `/proc/<node pid>/root`, checks with a canary read of the `ca.crt`
  beside it that auditd records reads there, and passes the file to Procedure E
  (`TRR9006_TOKEN_FILE`). E reads it through a marked copy of cat
  (`/usr/local/bin/trr9006-reader`). For the pre-emulation file log, the capture
  step also converts the records of the canary key `k8s_node_canary`, and the
  negative control fails when that log holds no file event (see
  [A negative control must read a record](#a-negative-control-must-read-a-record)).
  The validator prints how many file events the log holds (E's marked read, the
  canary read in the pre-emulation log, and any read of the watched file by the
  kubelet or by kube-proxy, when one occurs) and how many the rule matches (the
  kubelet is filtered). A false-positive control runs in the validate and the negative-control
  runs: the rule must match none of the kubelet's own token reads (an `Image` whose
  file name is `kubelet`, in any directory). Live CI has recorded no kubelet read of
  the watched token in any run so far (3 of 3 runs to 2026-10-23, each watched for
  about 2 minutes), so this control has had no live input. The kubelet filter is
  proven by the sidecar filtered case `kubelet-writes-projected-token` (`Image`
  `/usr/bin/kubelet`). A log with no kubelet read gets a notice, and the control does
  not fail.

### Container runtime layer (out of scope)

Shells in containers, container drift, miners, metadata-service calls from pods and
escape primitives beyond `setns` run below the API server, so the audit log never sees
them. auditd records carry no container identity, and CI collects no container-runtime
telemetry, so this repository records the layer as out of scope (vetted NO-GO,
2026-10-20, in the technique-selection ledger). Falco's stable, incubating and sandbox
rules are the reference there.

## Kubernetes API server detections (TRR9004–9010, 9025–9031, 9033–9035, 9039)

Several more Kubernetes techniques key on the same API server **audit log**, so one
shared `kind` cluster, one audit policy (`k8s/audit-policy-apiserver.yaml`), one
validator (`validate_apiserver_detections.py`), and one workflow
(`.github/workflows/validate-apiserver-detections.yml`) cover them all:

| TRR | Technique | Chokepoint rule(s) | Audit level |
|-----|-----------|--------------------|-------------|
| TRR9004 | RBAC (T1098.006) | `sigma/T1098.006/k8s_rbac_write.yml` + two Request-level severity rules (`k8s_rbac_privileged_grant.yml` high; `k8s_rbac_sensitive_permission_grant.yml` medium) + `k8s_eks_aws_auth_configmap_modified.yml` (EKS aws-auth, Procedure F) | Request (RBAC); RequestResponse for `kube-system/aws-auth` update/patch/delete, Request for the kube-system ConfigMap create |
| TRR9005 | Jobs/CronJobs (T1053.007) | `sigma/T1053.007/k8s_job_create.yml` + a node-runtime job-pod rule | Request |
| TRR9006 | Secrets (T1552.007) | `sigma/T1552.007/k8s_secret_access.yml` + a TokenRequest rule | Metadata |
| TRR9007 | Dangerous pod spec (T1611) | `sigma/T1611/k8s_podspec_host_access.yml` + a controller rule + a confinement (Unconfined) rule | Request |
| TRR9008 | Disable admission control (T1685) | `sigma/T1685/k8s_admission_webhook_disabled.yml` + a neuter grader + an enforcer-removal rule (the engines' default namespaces) and its any-namespace anchor | Request (RequestResponse for webhook-configuration update and patch) |
| TRR9009 | Impersonation (T1134) | `sigma/T1134/k8s_impersonation.yml` + a privileged-target rule | Metadata |
| TRR9010 | Indicator removal (T1070) | `sigma/T1070/k8s_events_deleted.yml` + a workload-deletion rule + a namespace-delete hunting rule | Metadata to fire; deletes at Request, so a dry run's DeleteOptions body is in the record |
| TRR9025 | Malicious admission webhook (T1546) | `sigma/T1546/k8s_admission_webhook_created.yml` + a create grader and a repoint grader | Request (RequestResponse for update/patch) |
| TRR9026 | Pod port-forward (T1572) | `sigma/T1572/k8s_pod_portforward.yml` (verb-agnostic subresource) + a nodes/proxy `/portForward/` rule | Metadata |
| TRR9027 | Cluster DNS poisoning (T1565.001) | `sigma/T1565.001/k8s_coredns_configmap_modified.yml` + a Corefile grader | Metadata + RequestResponse (the three DNS ConfigMaps) + Request (kube-system ConfigMap creates; drop that rule where Helm stores releases in kube-system ConfigMaps); OpenShift (E, F): RequestResponse for `openshift-dns/dns-default` update/patch/delete and `dnses.operator.openshift.io` update/patch, Request for `openshift-dns` ConfigMap creates and `dnses` create/delete/deletecollection |
| TRR9028 | Storage destruction (T1485) | `sigma/T1485/k8s_storage_volume_deleted.yml` (PVC/PV delete/deletecollection chokepoint; storage controllers filtered by identity) + `k8s_volume_reclaim_set_to_delete.yml` (a PV patch that sets the reclaim policy to Delete) | Metadata to fire; PVC/PV deletes at Request, so a dry run's DeleteOptions body is in the record; PV update/patch at Request for the reclaim grader |
| TRR9029 | Inhibit recovery (T1490) | `sigma/T1490/k8s_snapshot_or_backup_destroyed.yml` (one chokepoint: snapshot/Velero deletes + DeleteBackupRequest create) | Metadata (the snapshot.storage.k8s.io and velero.io CRDs log at the catch-all; no body row needed) |
| TRR9030 | Pod-bound SA token off its source (T1528) | `sigma/T1528/k8s_pod_token_used_off_source.yml` (the `pod-name` provenance marker vs the last `sourceIPs` entry) | Metadata (the markers and `sourceIPs` are request attributes on every record; no body) |
| TRR9031 | Lookalike pod name (T1036.005) | `sigma/T1036.005/k8s_pod_controller_name_mimicry.yml` (a bare pod created with an explicit controller-shaped name by a non-node caller) | Metadata (the rule reads only objectRef/user/verb); pods create is at Request in the lab and recommended policies, which the validator's Procedure C gate uses for its `trr9031` label marker |
| TRR9033 | Service exposure (T1133) | `sigma/T1133/k8s_service_exposed_nodeport_loadbalancer.yml` (NodePort/LoadBalancer `spec.type`) | RequestResponse for core `services` create/update/patch (the create carries the body at Request; the JSON-patch form needs the stored object); `services/status` stays at the Metadata catch-all (the controller confounder) |
| TRR9034 | Malicious image via an admission-policy verdict (T1204.003) | `sigma/T1204.003/k8s_admission_policy_image_violation.yml` (a policy-agnostic forwarder of a ValidatingAdmissionPolicy verdict on a workload: the `validation_failure` Audit annotation or the `denied request` Deny message) | Metadata (both markers; no body row needed, the existing pods/controllers Request rows carry them) |
| TRR9035 | CSR client-cert persistence (T1098.006, T1136) | `sigma/T1098.006/k8s_csr_client_cert_minted.yml` (create scoped by `signerName` + approve of the approval subresource) | Request for the `certificatesigningrequests` create (so `spec.signerName` is logged; the public CSR carries no key), Metadata for the `certificatesigningrequests/approval` update |
| TRR9039 | Service traffic hijack (T1557, T1565) | `sigma/T1557/k8s_service_endpoints_hijacked.yml` (a non-controller create/update/patch of a core `endpoints` or a `discovery.k8s.io` `endpointslices` object; the endpoint controllers filtered by identity) | Metadata (the catch-all; the rule reads only verb/resource/apiGroup/user, no body — the written-address grade is a documented gap, RULE_DEFECTS.md K70) |

The audit **level** is per technique: pods, workload controllers, RBAC, and
admission-webhook creates are logged at `Request` so `requestObject` carries the
privileged/hostPath fields, the bound role, the group subject, and the webhook
`clientConfig`. Every delete and deletecollection of pods, Events (core and
events.k8s.io), namespaces and the workload controllers is at `Request` too, so a
`kubectl delete --dry-run=server` (its DeleteOptions body holds `dryRun: ["All"]`) is in
the record and the rules' dry-run filters can read it; a delete's body is DeleteOptions
only, with no object body and no secret data. An update or patch of a webhook configuration is at `RequestResponse`,
so the stored webhooks are graded whatever the patch type. An update, patch or delete
of the three `kube-system` DNS ConfigMaps (`coredns`, `kube-dns`, `coredns-custom`) is
at `RequestResponse`, so the stored Corefile is graded whatever the patch type; every
ConfigMap create in `kube-system` is at `Request` (a create names no object when the
policy is evaluated, so the rule cannot name the three), so a delete-and-recreate
(TRR9027 Procedure D) is graded. For OpenShift (TRR9027 E and F) an update, patch or
delete of `openshift-dns/dns-default` is at `RequestResponse` (by `resourceNames`),
every ConfigMap create in `openshift-dns` is at `Request` (on OpenShift those are
`dns-default` and CA bundles, public certificates; on `kind` the emulation's
`dns-default` and the `kube-root-ca.crt` that kube-controller-manager publishes in
every namespace), and the DNS Operator object `dnses.operator.openshift.io` is at
`RequestResponse` for update and patch and at `Request` for create, delete and
deletecollection (it holds DNS configuration only). An update, patch or delete of the EKS
`kube-system/aws-auth` ConfigMap (TRR9004 Procedure F) is likewise at `RequestResponse`,
as EKS logs it, so the stored `mapRoles` after an update or patch are kept for triage
(its create falls to the kube-system ConfigMap create rule at `Request`); the
validator's `trr9004` sentinel gate needs only `Request` (the create body and the patch
body). aws-auth holds IAM role ARNs, Kubernetes usernames and group names, and no
credentials. Two costs come with these levels:
- A Corefile can hold plugin credentials (route53 `aws_access_key`, azure `secret`,
  tsig `secret`); every write to it then copies them into the log.
- Helm 2 (Tiller), and Helm 3 with `HELM_DRIVER=configmap`, store each release in
  `kube-system` as a ConfigMap whose body holds the rendered manifests, Secret data
  included. Such a cluster must drop the create rule.

Secrets and `serviceaccounts/token` stay at `Metadata`, never higher, because
`RequestResponse` would copy the Secret data and the signed token into the log.

These rules are intentionally generic, and a fresh `kind` cluster is full of
baseline matches: bootstrap RBAC writes, controller-created Jobs and Pods,
controller Secret reads, the kube-proxy and kindnet privileged pods, and the
bootstrap coredns ConfigMap. So the validator gates each rule on the emulation's
own marker (each `MANIFEST` entry in `validate_apiserver_detections.py` names its gate):
for example a `trr90NN-` object name, the `trr9009` impersonated user or group, the
`trr9006` namespace with a non-system caller, a `trr9005-` Job label on the node
sensor, the `trr9004` sentinel in the fixed-name `kube-system/aws-auth` write (whose
object name cannot be prefixed), or the `trr9027` sentinel in each procedure's DNS-ConfigMap write (procedure A patches
`coredns`; B and C create `kube-dns` and `coredns-custom` by server-side apply, a
patch by name that the policy logs with its body; D deletes `coredns` and recreates it
with the sentinel, then restores the saved object and fails the step unless the restored
Corefile matches byte for byte; each is proven separately), or, for the OpenShift
procedures, a patch or update whose request body holds the `trr9027poison` sentinel
zone: E patches `openshift-dns/dns-default` and F patches `dnses.operator.openshift.io/default`.
`kind` has neither object, so E and F first create inert ones (an `openshift-dns`
namespace and a `dns-default` ConfigMap, and the vendored DNS Operator CRD and a
`dnses/default` object), all labelled `app.kubernetes.io/part-of=trr9027`; that label
is why these two gates read only the request body and need a patch or update, so the
setup creates cannot pass them. The cleanup deletes only the labelled objects, the CRD
included. The negative control proves a pass depends on the emulation, not the
baseline. It fails when one of its three logs is not given or holds no record (see
[A negative control must read a record](#a-negative-control-must-read-a-record)).

**Per-procedure gates and the emulation ledger.** A `MANIFEST` entry's gate is either
one callable (any marked record passes, as before) or a list of `(procedure, gate)`
pairs. With a list, the entry passes only when **every** procedure has a matching record
of its own, so one procedure that fails silently — or whose write the API server refused
— fails the entry; in `--expect-miss` mode the entry fails if **any** one procedure
matches. Most gates are built with `rec(verb, resource, sub, name|prefix, ns, user,
also, code, window)`; a gate that needs a precise helper (a body sentinel, a JSON-patch
operation list, a marker in the `requestURI`) is bound to its procedure with
`win(gate, window, code)`. Both, by default, require an accepted response (a 2xx, or 101
for a streaming upgrade), so a cleanup `DELETE` that hit a 404, or a refused create, can
no longer stand in for a procedure. Two procedures are refused by design, and their
gates say so. TRR9009's denied impersonation probes (A, the group probe, C, D and the
gap) pass only on a `403`, and a `200` there fails the gate, because it would mean a
throwaway identity had gained rights; only the `system:masters` list is expected to be
`200`. TRR9026 Procedure C sends an un-upgraded `nodes/proxy` GET that the kubelet
refuses: its gate takes any response code (`code=None`), because the audit record is
the proof and no live record has pinned the kubelet's refusal code yet. The atomic
passes on the kubelet's upgrade refusal (or on an unexpected success, which the API
server audits too) and fails on any other error.

The `--ledger` flag binds each procedure gate to its own time window and exit status.
Each emulation appends one JSON line per procedure to `$DETENG_LEDGER`
(`{"trr","procedure","start","end","exit","expect"}`, UTC to the microsecond); with a
ledger, a gate also requires the record's time (`requestReceivedTimestamp` for an audit
event, `Timestamp` for a node file event) to fall inside that procedure's `[start, end]` and the procedure to have exited as expected, and a missing
row is reported as "did not run". This tells apart two procedures that send the same
request shape, and fails a procedure that did not run or failed. Without `--ledger` the
gates fall back to fields only, so a local run and an old log still work (the CI negative
control runs without a ledger, on field gates only). The CI job sets `DETENG_LEDGER`,
passes `--ledger`, and uploads the ledger with the logs so a reviewer can re-run the
validator offline (`--ledger` is refused with `--expect-miss`, so the negative control
can never be narrowed to a window). A documented gap is asserted with an **absence
check**: with a ledger, TRR9006 Procedure E (an on-disk token read) must leave no
`k8s_secret_access` or `k8s_secret_token_request` event by a non-system caller (in any
namespace) in E's window. Controller and kubelet reads (`system:*`) are left out so that
background traffic cannot flake the check. The check also fails when E did not run or
failed, and when a matching event has no `requestReceivedTimestamp` to place it in time.
A ledger line that does not parse, or is not a row with `trr` and `procedure`, fails
the run, because a corrupt ledger proves nothing. So does a line with bytes that are
not UTF-8, and a ledger that is a directory. A row whose start is after its end fails
the run too, with an error that names the procedure and the two times as the ledger
holds them (`line 2 (9004.b): the window of the procedure starts after it ends (start
'...', end '...'), so no record can be in it: the clock that wrote the ledger is
wrong`). Before this check, the gates of such a procedure missed rules that matched,
and the run reported a `MISS` (2026-11-13). A start equal to the end is a window.
After any of these problems the TRR9002, TRR9003 and API server validators judge no
rule. A `--json` path that a validator cannot write (a directory) is an `ERROR`, and
the run exits 1.

The emulation scripts take `start` and `end` from bash (`EPOCHREALTIME`, bash 5.0 or
later) and not from `date +%6N`. `date` of uutils coreutils 0.10.0 (Ubuntu 26.04)
prints `%6N` without the leading zeros of the fraction, and a start that is almost
1 s late puts the record of the procedure outside its window. With an older bash
the script calls `date` with `%N` and keeps six digits. A `date` that has no `%N`
(bash 3.2 with the `date` of macOS) prints the letter `N`, and the function then
prints a text such as `2026-11-13T20:23:06.NZ`. The validators read that text as the
whole second (Python 3.11 and later). The window of the procedure then starts and
ends up to 1 s early, and a record from the last second of the procedure can be
outside it. Use bash 5 there. bash writes `EPOCHREALTIME` with the decimal point of
the locale. The function reads `.` and `,`. In a locale with a different decimal point
(glibc has one, `ps_AF`) the function fails, and the script stops before its first
procedure: run the script with `LC_ALL=C` there. The gate tests hold the function
(`LedgerClock` and `DateWidth` in [`tests/test_labs.py`](tests/test_labs.py)).

**Must-not-match checks.** With a ledger, `MISS_MANIFEST` asserts that a rule stays
quiet on the emulation's own server-side dry runs, which persist nothing. The `dryrun`
control of the TRR9008, TRR9010 and TRR9025 atomics creates objects named
`trr9008-dryrun-`, `trr9010-dryrun-` and `trr9025-dryrun-`, sends each write with
`--dry-run=server` (Event, pod, Job and namespace deletes, and a deletecollection of
the Events (both groups) and pods of its namespace; a webhook neuter patch and delete; a
Deployment patch, both `kubectl scale` shapes, a delete and a deletecollection in
`gatekeeper-system`, and the delete of that namespace; a webhook repoint patch), and
checks that nothing changed. kubectl delete never sends a deletecollection, so the
control sends each one with `kubectl delete --raw` of the collection URL and a
DeleteOptions body that holds `dryRun: ["All"]`. Each entry is `(folder, rule, label,
gate)`, and the gate is one callable or a list of `(shape, gate)` pairs built with
`dry()` (`rec(..., dry_run=True)`). The gate tests the verb, resource, subresource, the
dry-run object (its name prefix, the control's namespace, or the exact namespace
`gatekeeper-system`), the window and an accepted response, not the dry-run marker. A
shape passes only when at least one record passes its gate (so a control that did not
run, failed or was refused fails the check), the rule matches none of them, and the
rule matches at least one of them once the dry-run marker is removed (the `dryRun`
parameter of the query and `requestObject.dryRun`). So a rule that is quiet because
the record lacks a field it reads (a policy that logs the request at Metadata, or
another request shape) fails the check too, and a record that does not show the dry
run fires the rule. The real creates of the control use another verb, and the requests
that delete its objects are sent from the atomic's cleanup, after the control's window;
the controller teardown that follows (the namespace controller's sweep, the kubelet's
final pod delete) can fall in a later procedure's window. No positive gate (`rec()` or
`win()`) selects a record whose object name or namespace begins with one of these
prefixes (`DRY_RUN_PREFIXES`), and a MISS explanation's `[gate: ...]` says so. Without
`--ledger`, and in `--expect-miss` mode, the checks do not run.

Module-level `PROCEDURES` maps `(trr_id, LETTER)` (e.g. `('TRR9004', 'A')`) to the sorted
rule paths that gate that procedure with a gate of its own. It is the interface for the
procedure coverage report (`research/tools/coverage_report.py`), so that a procedure
counts as proven by a gate of its own, not by a file-name substring test.

```
python3 detections/validate_apiserver_detections.py --dry-run     # compile only
python3 detections/validate_apiserver_detections.py \
  --audit-log /tmp/kube-apiserver-audit.log --cri-log /tmp/cri-pods.jsonl \
  --file-log /tmp/node-file-events.jsonl --ledger /tmp/emulation-ledger.jsonl
```

TRR9006 Procedure E (reading an already-mounted token off disk) bypasses the API
server, so it leaves no audit event. Its rule
(`sigma/T1552.007/linux_k8s_sa_token_read.yml`) reads Sigma's `linux` / `file_event`
log, which the audit loop does not produce; CI stands in a node file-event sensor
(C2-7, see [Node file-event sensor](#node-file-event-sensor-trr9003-strategy-3-trr9006-strategy-3)).
The runner's auditd watches one projected token file of the node's kube-proxy pod for
reads, through a per-file watch on `/proc/<node pid>/root` (the token's tmpfs is
mounted inside the node's mount namespace, where a tree watch added from the runner
cannot see it). Procedure E reads that file through a marked copy of cat
(`/usr/local/bin/trr9006-reader`), `k8s/auditd_file_events.py` converts the records,
and the validator gates the rule on that read (`--file-log`, the `file` source). The
audit-log gap is proven at the same time:
with a ledger, the absence check asserts no secret-read or token-request event by a
non-system caller in E's window.
The TRR9007 static-pod delivery also skips the API server's admission, but the kubelet's
mirror create is audited as `system:node:<node>` and carries the spec at `Request` level,
so the `9007 static` entry match-gates the pod-spec chokepoint on it (`create pods`, a
`trr9007-escape-static-` name, a `system:node:` caller, in the gap procedure's window);
the emulation polls up to 60 s for that mirror pod and fails if it never registers.
TRR9003's CRI rule for the static pod is not compiled by this validator;
`validate_staticpod_detections.py` compiles and match-gates it on the TRR9003 emulation.

## Managed platforms: the audit-policy simulator

Every Kubernetes audit rule (TRR9002, TRR9003 and the API server TRRs) is proven under
the lab policies in [`k8s/`](k8s/). A managed cluster runs its own audit policy, and
on a managed platform (EKS, GKE, AKS) the user cannot change it.
[`k8s_policy_coverage.py`](k8s_policy_coverage.py) evaluates an audit policy the way
the API server does (kubernetes v1.36.4 `pkg/audit/policy/checker.go`: first matching
rule wins, users, groups, verbs, namespaces, resources with subresources and
wildcards, resourceNames, non-resource URLs, omitStages), builds the records that each
sidecar case's request leaves under that policy (no record at None, no `requestObject`
below Request, no `responseObject` below RequestResponse, plus a RequestReceived
record where that stage is not omitted), and runs the real rule on them. It reports,
per rule and policy, the positives that still fire, the near-misses that stay quiet
and the negatives that start to fire (for example a dry-run filter that lost its
body). A record never gains a body: where a policy logs more than a case record holds,
the table marks the cell `~` when the rule reads that missing body, so that case is
not proven on that platform. Where a policy keeps the RequestReceived stage (the k3s
starter policy; some AKS and EKS rules), one request writes two records, and a rule
that can match a record without a `responseStatus`, `impersonatedUser` or body field can
alert twice for it
(see [k8s/PLATFORMS.md](k8s/PLATFORMS.md#audit-levels)). The policies are the three lab policies, the recommended
production policy ([below](#recommended-production-audit-policy)), and the published EKS,
GCE kube-up, AKS (kube-audit and kube-audit-admin), OpenShift (Default and
WriteRequestBodies, 4.17 and 4.18 and later) and k3s starter policies, vendored with
their sources, licenses and digests in
[`k8s/provider-policies/SOURCES.md`](k8s/provider-policies/SOURCES.md). It models the
policy only, not a provider's log pipeline, and a published policy is not a capture.

[`k8s/PLATFORMS.md`](k8s/PLATFORMS.md) joins this result and the provider-mapping result
into one table per rule and platform log shape (EKS, AKS, GKE, OpenShift, k3s), with a
sourced summary of each platform; `k8s_platforms_md.py --write` regenerates its tables.

```bash
python3 detections/k8s_policy_coverage.py            # the table
python3 detections/k8s_policy_coverage.py --detail   # and every lost positive
python3 detections/k8s_policy_coverage.py --update   # rewrite k8s/policy_coverage.json
python3 detections/k8s_policy_coverage.py --self-test --check   # what CI runs
python3 detections/k8s_platforms_md.py --write       # then rewrite k8s/PLATFORMS.md
```

The committed result, [`k8s/policy_coverage.json`](k8s/policy_coverage.json), has a
documented schema (the script's docstring). `--check` fails when a rule, a sidecar, a
policy file, a validator MANIFEST or the evaluator's output changed and the file was
not regenerated, so a pull request that changes a Kubernetes rule or its cases also
runs `--update` (and then `k8s_platforms_md.py --write`).
`--check`, `--update` and the table also run a home check: the home
of a rule is the lab policy of the validator whose MANIFEST registers it, and under
that policy every positive must fire and no negative may fire, because CI proves that
live. The platform gaps it found are in [`RULE_DEFECTS.md`](RULE_DEFECTS.md) (the
platform entries after K36).

**Merge path.** `k8s/policy_coverage.json` is under `detections/k8s/`, which the
`automerge` workflow's content allowlist (rail 8) does not count as content. So a pull
request that regenerates it needs a human merge, and one that changes the result
without regenerating it fails `platform-coverage`. Whether to add the file to that
allowlist (it is derived, and `--check` recomputes it, as `benign/scores.json` is) or
to make `platform-coverage` a required check is a decision for the maintainer.

## Recommended production audit policy

[`k8s/audit-policy-recommended.yaml`](k8s/audit-policy-recommended.yaml) is the audit
policy to deploy where you set the API server's `--audit-policy-file` (kubeadm, k3s,
RKE2, kind and similar). It gives every Kubernetes audit rule what it needs: it is the
union of the three lab policies for one API server, without the lab-only parts, with
each body rule narrowed to the groups, resources and verbs that the rules read, and each
rule line names the detection rules it serves. Secrets and TokenRequest stay at
Metadata (its first two rules), ConfigMap reads stay at None (the ConfigMap read
detection is NO-GO), and deletes are logged at Request, so the dry-run filters work
([K39](RULE_DEFECTS.md#k39-delete-dry-run-body-filters-have-no-input-where-a-platform-logs-deletes-at-metadata)).
EKS and AKS do not take a custom policy, GKE supplies its own policy file (whether a user
can replace it is unverified: the GKE page was not reachable when this was written), and
OpenShift takes an audit profile; the file's header says what to do on each. On
OpenShift, the WriteRequestBodies profile logs the body of every ConfigMap write in every
namespace: read the file's OPT-IN warning (Helm release payloads, credentials in
ConfigMaps) before you set it.

- **Deploy.** Set both flags: without `--audit-log-path` the API server writes no log
  file. kubeadm: `apiServer.extraArgs` (`audit-policy-file`, `audit-log-path`; name/value
  pairs in the v1beta4 config API) and two `extraVolumes` entries, one for the policy
  file (read-only) and one for the directory of `audit-log-path` (read-write,
  `DirectoryOrCreate`), as in
  [`k8s/kind-apiserver-recommended-cluster.yaml`](k8s/kind-apiserver-recommended-cluster.yaml).
  Without the second one the log stays inside the API server container and is lost when
  it restarts. k3s: `--kube-apiserver-arg=audit-policy-file=<path>` and
  `--kube-apiserver-arg=audit-log-path=<path>`. RKE2: the `audit-policy-file` option; RKE2
  names its CoreDNS ConfigMap `kube-system/rke2-coredns-rke2-coredns`, which no TRR9027
  rule selects, so the TRR9027 rules do not cover RKE2
  ([K47](RULE_DEFECTS.md#k47-trr9027-coredns-rules-rke2-names-its-corefile-configmap-rke2-coredns-rke2-coredns)). kind:
  [`k8s/kind-apiserver-recommended-cluster.yaml`](k8s/kind-apiserver-recommended-cluster.yaml).
  The API server reads the file when it starts, and a file that does not parse stops it:
  try it on kind first.
- **The opt-in line.** The kube-system ConfigMap-create rule is commented out
  (`# OPT-IN:`). It logs the body of every ConfigMap created in kube-system, which can
  hold Helm 2 or `HELM_DRIVER=configmap` release payloads (Secret data and chart values).
  Without it, a recreated kube-system/coredns (TRR9027 Procedure D) reaches the log at
  Metadata: the chokepoint fires, and the Corefile grader cannot grade it.
- **Cost.** On the lab's live benign capture (1449 records at commit `50e606f`) no request
  moves between None and a logged level against the API server lab policy, so it writes
  records for the same requests, with about 10 KB fewer request bodies (an estimate). The
  one difference in what is logged at all: it logs `pods/exec` and `pods/attach` for every
  caller, where the lab policy drops their reads by three control-plane users that do not
  send them. A local run on a kube-apiserver v1.36.4
  binary (etcd and kube-controller-manager, no kubelet or scheduler) of the TRR9004,
  9006, 9008-9010, 9025 and 9027 atomics wrote 1108 records under each policy, and 2%
  fewer bytes under the recommended one. At Request and higher, an apply patch with a
  YAML body leaves no record at all
  ([K23](RULE_DEFECTS.md#k23-apply-patches-with-a-yaml-body-no-audit-record-at-request-level-or-higher)),
  and a default `kubectl debug` fires `k8s_podspec_host_access`
  ([K34](RULE_DEFECTS.md#k34-k8s_podspec_host_access-a-default-kubectl-debug-from-kubectl-v136-adds-sys_ptrace)).
- **Known gap.** The API server evaluates the policy on the authenticated caller, before
  impersonation, so an impersonated get, list or watch of the resources that the noise
  rule drops (ConfigMaps, Events, Endpoints, Leases, EndpointSlices, nodes/status,
  pods/status) leaves no record, and the TRR9009 rules cannot fire on it
  ([K46](RULE_DEFECTS.md#k46-k8s_impersonation-an-impersonated-read-that-the-policy-logs-at-none-leaves-no-record)).
  Scoping that rule to system callers closes it for every caller outside that scope, at
  a volume cost: a decision for the maintainer.
- **Simulator proof.** The `recommended` column of
  [`k8s_policy_coverage.py`](k8s_policy_coverage.py): every positive of every rule fires
  (441 of 442), except `recreate-coredns-create-procD` of `k8s_coredns_corefile_poisoned`,
  which needs the opt-in line, and no negative fires. `--check` fails when that changes
  (the recommended check), and the self-test pins the key levels and every cell of the
  body rules, and shows that with the opt-in line on, every positive fires. The self-test
  also runs the selection check: each request that a rule's `select` items (and its
  `sel` items that name a resource) name (every
  resource of a group that an item selects whole, not only the sidecar's requests, for
  example a ValidatingAdmissionPolicy dry-run delete) must be logged at the level that
  the item's sidecar requests show it needs; only the opt-in line's requests may fail it.
  `--needs` prints, for each rule, the lowest uniform level at which all its positives
  fire, the requests of its positives, and the level its negatives need (the `needs` key
  of [`k8s/policy_coverage.json`](k8s/policy_coverage.json)). The requests are those of the
  sidecar positives: a sample of what the rule selects, not a complete list, so read the
  rule's detection before you write a policy from them.
- **Live proof.** The non-required `validate-apiserver-recommended` job in
  `.github/workflows/validate-apiserver-detections.yml` mounts the file on the pinned kind
  cluster and runs the same atomics, sensors, benign workload, ledger and negative
  control as `validate-apiserver`, with `validate_apiserver_detections.py --policy
  recommended` (which needs `--ledger`). Three rows run a policy gate in place of their
  MANIFEST gate (`POLICY_GATES`): `9027 D` (the chokepoint) must pass on D's accepted
  create of kube-system/coredns in D's ledger window, logged with no body, and `9027 B` and `9027 C` need a RequestResponse record
  with the trr9027 sentinel in the request body, so the job proves the policy's
  RequestResponse row for kube-dns and coredns-custom. One row is an expected miss
  (`EXPECTED_MISS`): `9027 D create` (the Corefile grader) must miss, the ledger window
  must hold D's create logged without a body, the grader must not match it, and a pass
  fails the job. Every other MANIFEST and MISS_MANIFEST row must pass, as in
  `validate-apiserver`.
  It runs when its inputs change (the policy, its kind config, the validator, the rule
  folders of the ten techniques, `sigma_eval.py`, `sigma_explain.py`, the requirements,
  the sensors, the benign workload, the atomics or the workflow), weekly, and on a manual
  dispatch with the pinned node image (the version matrix's dispatches pass `node_image`
  and skip it). It is not a required check, but its failure turns the workflow's weekly
  run red (the badge in the top-level README, and schedule freshness). The TRR9002 and
  TRR9003 rules (exec, attach, ephemeral containers, node proxy, static pods) are proven
  for this policy by the simulator only; CI proves them live under their own lab
  policies.

```bash
python3 detections/k8s_policy_coverage.py --policy recommended   # the column
python3 detections/k8s_policy_coverage.py --needs                # what each rule needs
python3 detections/validate_apiserver_detections.py --policy recommended \
  --audit-log /tmp/kube-apiserver-audit.log --ledger /tmp/emulation-ledger.jsonl
```

## External cloud detections (AWS, Azure, GCP)

The cloud techniques (the AWS, Azure and GCP rows of the
[research index](../research/README.md#index)) key on a cloud provider's audit log instead
of Linux syscalls or the Kubernetes API server, so they have their own validator
(`validate_cloud_detections.py`) and workflow (`validate-cloud-detections.yml`). The
validator's `MANIFEST` lists every cloud rule it proves (it is the list of the
`evidence` entries of the proof sidecars, [`proof/`](proof/)), and each TRR's `## Detections`
table names its own rules. The first five, as examples:

| TRR | Technique | Log | Chokepoint rule |
|-----|-----------|-----|-----------------|
| TRR9011 | IMDS creds used off-instance (T1552.005, AWS) | CloudTrail | `sigma/T1552.005/aws_imds_creds_used_off_instance.yml` |
| TRR9012 | Leaked long-term access key (T1078.004, AWS) | CloudTrail | `sigma/T1078.004/aws_leaked_access_key_recon.yml` |
| TRR9013 | Entra federated-identity backdoor (T1098.001, Azure) | Entra audit + Azure Activity | `sigma/T1098.001/entra_app_federated_credential_backdoor.yml` + `azure_managed_identity_federated_credential_backdoor.yml` |
| TRR9014 | Public IAM exposure (T1098.003, GCP) | Cloud Audit Logs | `sigma/T1098.003/gcp_public_iam_member_grant.yml` |
| TRR9015 | GitHub-OIDC role-trust abuse (T1098.001, AWS) | CloudTrail | `sigma/T1098.001/aws_github_oidc_role_trust_abuse.yml` |

Cloud has no free live target to run the attacks against, so the loop is proven on
**recorded logs** rather than a live run. Each technique ships committed,
schema-faithful fixtures under `cloud/fixtures/<trr>/`: an **attack** set and a hard
**benign** baseline for each log it reads. Every field path is a real field of the
provider's audit log, grounded on the provider's schema docs and real samples (see
each TRR's References); only safe markers are used, for example RFC 5737 TEST-NET and
RFC 1918 private IPs, RFC 2606 `example.com`, the AWS doc account `123456789012`,
placeholder IDs, and `trr90NN-` resource names. The validator runs each rule
through the **same pySigma SQLite backend** the Kubernetes validators use (`sigma_eval.py`),
and a technique passes only if the rule fires on its attack fixture (carrying the
emulation's marker) **and** matches nothing in the benign baseline.

Both fixtures that `MANIFEST` names for a rule must be files, and the benign baseline
must hold a record, because a negative control that read no record cannot fail:

- A rule whose attack or benign fixture is missing gets an `ERROR` row that names the
  file. There is no state for a fixture that comes later: add the `evidence` entry of
  a rule to its proof sidecar in the change that adds its two fixtures.
- An entry of `evidence` that is not complete (the keys `trr`, `provider`, `note`,
  `attack`, `benign` and `marker`; `provider` is `AWS`, `Azure` or `GCP`; each
  fixture path starts with `../../cloud/fixtures/`), and a sidecar that is not YAML,
  give an `ERROR manifest` line and fail the run, also with `--dry-run` and `--report`.
- The loader reads a JSON array of records, one JSON object (one record), an
  envelope (an object with the key `Records`, `value`, `items` or `entries`, whose
  list holds the records), or JSON lines (a line ends at LF). It reads each line of
  JSON lines as it reads the one object of a file: CloudTrail writes each log file
  as one envelope on one line. An object that holds an envelope key is an envelope,
  so one record that holds such a key goes in a JSON array (`[{...}]`). The loader
  reads only the list of an envelope. Beside its list, an envelope holds only these
  page keys, each with a value of its type: `nextLink` (Azure REST), `@odata.context`,
  `@odata.nextLink` and `@odata.deltaLink` (Microsoft Graph) and `nextPageToken`
  (Cloud Logging `entries.list`), each a string or null, and `@odata.count` (Graph
  with `$count=true`), an integer of 64 bits. A key in another letter case is another
  key. No value of these types can hold a record. Write any other list page as a JSON
  array of its records: a page of Google Workspace Reports (`kind`, `etag`), of a GCP
  compute list (`kind`, `id`, `selfLink`), a kubectl `List`, a list of Azure DevOps
  (`count`) or of the legacy Azure AD Graph (`odata.metadata`, `odata.nextLink`).
- A rule whose fixture the loader (`load_fixture()`) cannot read as records gets an
  `ERROR` row that names the fixture, and the line or the element (from 1) where
  there is one. Such a fixture holds bytes that are not UTF-8 (the row names the
  first such byte and its character in the line) or starts with the byte order mark
  of UTF-8; is JSON that is not an array or an object (`null`, `7`), or an object (the
  file, or a line of JSON lines) whose envelope key holds no list
  (`{"Records": null}`, `{"value": "x"}`); is an envelope that holds another key beside
  its list (an attack record with `"items": [...]`, also `"items": []`, a second
  envelope key, `"meta": 1`, a page key in another letter case) or a page key whose
  value is not of its type (a list, a number or `true` in `nextLink`, an object in
  `@odata.context`, `true` in `@odata.count`), which the row names with the list and
  the other keys (sorted, at most 3 and the number of the others, each cut at 40
  characters), or else with the page key; holds an object with one key two times (`json` keeps only the last
  value, so `{"Records": <attack records>, "Records": <benign records>}` would give
  the benign records only), which the row names by the fixture or the line for the
  object of the file or of a line, and else by its record; holds a line that is not
  JSON (JSON lines), or JSON that the loader cannot read (a number with too many
  digits, which the row names by its record: such a number beside the list of an
  envelope, as the value of another key or of a page key, and an object with a key
  two times are refused first; nesting too deep for `json`, which the row names by its line
  in JSON lines or in a document of one line, and else by the fixture only; nesting
  too deep to flatten, which the row names by its record); or holds a record that is
  not a JSON object (`null`, `[]`, `1`, `"x"`) or that one event table cannot hold (two
  keys of the record that give one field, as `{"a": {"b": 1}, "a.b": 2}` does:
  `flatten()` keeps only one value, so a benign baseline could hide an attack value
  under the other key; two
  keys of the record that differ only in letter case, a key `rowid` or `_rowid`, a
  key with a NUL or a lone surrogate, a value that SQLite does not hold as it is:
  an integer outside 64 bits, `NaN` or `Infinity`, a text with a lone surrogate; see
  "Field names" in [`SEMANTICS.md`](SEMANTICS.md#2-the-record)). Keys of two records
  that differ only in letter case are no problem: they share one column. A fixture
  that is a directory gets the row of a missing fixture above. For example:

  ```text
  ERROR [TRR9012 AWS] aws_leaked_access_key_recon.yml: the benign fixture detections/cloud/fixtures/trr9012/benign.json, element 4 of the array: a record that is not a JSON object (null). The loader cannot read it, so nothing proves the rule -- leaked long-term access-key orientation + enumeration
  ```

  `check_null_safety.py`, `check_sufficiency.py` (R2 for the benign fixture, R4 for
  the attack fixture) and `check_variants.py` read the fixtures with the same loader.
  Each fails the rule with a line that names the fixture (the loader names a
  directory as such), and exits 1.
- A rule whose benign baseline holds no record gets a `FAIL` row with `NEGATIVE
  CONTROL VACUOUS`. The count is the number of records that the loader returns, which
  is the set that the rule is run on: `[]`, a file of zero bytes or of blank lines,
  and an envelope with an empty list (`{"Records": []}`) hold no record.
- Each of these fails the run (exit 1), and `--report` does not waive them. The
  `--json` report gives the `ERROR` row of the rule too.
  `--report` makes only a miss non-fatal: a rule that did not fire on a marked
  record of its attack fixture, or that fired on a benign record.

A baseline that holds records must also be **hard** (roadmap item R2e). The
validator grades each benign record against the rule (`sigma_explain.py`; the line
`benign baseline graded: ...` under each row), and the baseline is hard when one
record or more is a near-miss or a filtered negative of the rule through a flip item
that meets three conditions:

- **(a) The attack differs there.** Some marked attack hit (a record of the attack
  fixture that fires the rule and carries the marker) differs from the record on the
  field that the item reads: the item holds on the one and fails on the other. A
  near-miss of a branch that the attack does not use does not count: the item fails
  on the attack hit too (a ModifySnapshotAttribute look-alike, for a rule whose
  attack shares an AMI).
- **(b) The item is not surface only.** The item is a filter, or it reads a field
  outside `SURFACE_FIELDS` of `check_sufficiency.py`, or the rule has a
  `chokepoint` waiver in its proof sidecar. A near-miss on `eventName` or `operationName` alone (a
  `roleAssignments/delete` for a rule on `roleAssignments/write`) does not show that
  the rule keys on its argument.
- **(c) A filter is not a placeholder.** A filter item counts only when it holds on
  the record through a value that is not a documentation address (RFC 5737:
  `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and their hosts; RFC 3849:
  `2001:db8::/32`). The rules list such ranges in an allowlist as a placeholder for
  the operator's own ranges, so a record that only such an entry filters proves
  nothing about a real environment.

For a correlation rule the unit is the event set, and only a near-miss on a base
atom (`base:<ref>`) counts: a repair of the group-by, the timespan, the order or the
threshold moves the same events. (No cloud rule is a correlation today; the gate
tests plant one.)

Two rows fail a baseline that is not shown to be hard:

- `NEGATIVE CONTROL NOT HARD: the benign baseline <path> holds no near-miss or
  filtered record of the rule that differs from the attack in a discriminating field
  (<grade counts>)`. The lines under the row name each near-miss or filtered flip
  that does not count, and why. When sigma_explain disagrees with the compiled rule
  on a record, that record cannot count, and the row says so.
- `NEGATIVE CONTROL NOT GRADED: the benign baseline <path> could not be graded
  (<why>)`, when `sigma_explain.py` or `check_sufficiency.py` does not import, or
  sigma_explain cannot load the rule or grade the baseline. The check fails closed.

Each of the two fails the run (exit 1), also with `--report`. A benign hit is a miss,
which `--report` makes non-fatal. But when the rule fires on the only hard record of
its baseline, no hard record stays: the row is then also `NOT HARD`, and `--report`
does not waive that. In the `--json` report
the result is a `FAIL`, `benign_grading.hard` is `false` (and `benign_grading` is
`null` for a baseline that was not graded), and the report exits 1. A rule without a
marked attack hit fails for its attack, and its baseline is not judged
(`benign_grading.hard` is `null`).

What the check does not cover:

- One hard record is the bar, not one for each branch of the rule. A rule with many
  branches (`aws_resource_policy_made_public.yml`: 87 items) passes with one
  near-miss. The sidecar cases test the other branches, and `check_sufficiency.py`
  warns on a rule whose negatives exercise few of its items (R5).
- A hard record need not be a copy of an attack record. The check compares the flip
  item with the attack, not the whole record: a record that differs from the attack
  in many fields that the rule does not read still counts.
- For a correlation rule, conditions (a) to (c) are not applied to the items of a
  base, and a near-miss on `base:<ref>` also counts when the set only lacks the event
  of that base (the grade cannot tell that from a base event that breaks one item).
- `SURFACE_FIELDS` lists `properties.resultType` but not the top-level
  `resultType` of the Azure Activity Log, so a near-miss on that field alone counts.
- `check_sufficiency.py` still counts a fixture record that only a placeholder
  filters as a verified negative of the rule (R2 does not apply condition (c)).
- A `MANIFEST` entry whose rule file does not exist is still `PENDING`: the validator
  prints it, does not count it and does not fail on it. `check_sufficiency.py` fails
  that tree.

The benign baseline is deliberately hard: it hits the same log source, method, and
structural fields as the attack and differs only on the discriminating field (the
off-instance source IP, the identity type, the FIC issuer, the public-vs-specific
principal, the pinned-vs-wildcard OIDC subject). The check above asks each baseline
for one such record: one flip from firing, through a discriminating item on which a
marked attack hit differs (see what it does not cover, above). So a pass shows that
the rule keys on that item of the technique's chokepoint, not only on the fixture's
shape or marker.

```
pip install -r detections/requirements.txt
python3 detections/validate_cloud_detections.py --dry-run   # compile every cloud rule
python3 detections/validate_cloud_detections.py             # attack fires + hard control holds
```

The runnable emulations (`atomics/<TECH>/src/`) perform the real attack in **your own**
cloud account, guarded by a `TRR90NN_LIVE=1` opt-in, and are **not run in CI** — they
need credentials and, for the data-plane / off-instance cases, cloud resources. The
committed fixtures are what CI validates, and each emulation can print its recorded
fixture with `--show-fixture`. To make an empty account for those runs, see
[`docs/setup/cloud-sandbox.md`](../docs/setup/cloud-sandbox.md).

Because the nested list fields in these logs (CloudTrail `sessionContext` aside —
Azure `targetResources[]`, GCP `bindingDeltas[]`/`members[]`, and the URL-encoded AWS
trust policy) flatten to searchable text, the rules match those with `|contains` over
the flattened field, which is how a SIEM indexes nested JSON. The rule descriptions note
where a production pipeline should decode/parse a field (e.g. the URL-encoded IAM trust
policy) for a more precise match.

## External records (splunk/attack_data)

The validators prove a rule on records that the agent wrote or emulated. The
external-records gate (`check_external_records.py`, roadmap item R3) runs each rule on
records that the agent did not write: the datasets of
[splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0) of the rule's
technique. [`external/README.md`](external/README.md) says what each file of
`detections/external/` holds, the licence, and how to change the pin.

**What it proves.** A rule fires on a capture that a third party made of its
technique: an emulation of the agent that reads the wrong field, or a field name in
the wrong letter case, does not show in the validators, and it shows here as a
`MISS`.

**What it does not prove.**

- A dataset is not labelled record by record. `SOURCES.json` pins the attack records
  of each dataset on which a rule fires (`attack`, roadmap item R3b;
  [`external/README.md`](external/README.md#sourcesjson)), and a hit is a `FIRE` only
  on a pinned record: a hit on the benign twin of the FIC dataset of T1098.001 is a
  `MISS`, and a hit on a dataset with no pin is `UNPINNED`. A pin is a human reading of
  the yml and the records; the gate does not prove it, and a pin of `"all"` (a capture
  with no label for each record) also pins the background records of the capture.
- The authors edited some records (the FIC yml says that tenant details were
  replaced). A dataset is a third-party sample, not a live capture.
- The same technique is not the same procedure. Most same-technique pairs do not
  fire, and most of these misses are correct (another procedure, or a capture that
  does not record what the rule reads). A declaration says so, or a defect entry.

**Pairs.** A rule and a dataset are same technique when the ATT&CK ID of the folder
of the rule (`detections/sigma/<ID>/`) is in the `mitre_technique` of the dataset's
yml, and a record of the dataset goes to the log source of the rule by its own shape:
a CloudTrail record (`eventSource` and `eventName`), an Azure Monitor record by its
`category` (`AuditLogs`; the sign-in categories; `Administrative`), a Kubernetes audit
event (kind `Event`, apiVersion `audit.k8s.io/*`) or a raw auditd SYSCALL record. The
auditd records are built by `auditd_records.syscall_event()`, the function of the
Linux validator, with the syscall names of `external/syscalls_x86_64.json` (Linux
v6.18). Another attack tag of the rule gives `RELATED`. A parent or a sub-technique of
the technique gives no pair. A raw auditd dataset of a CVE exploit has a `procedure`
label in `SOURCES.json`, and a rule whose `cve.*` tags do not include one of its CVEs
gives `OTHER-PROCEDURE`. `RELATED` and `OTHER-PROCEDURE` are reported, not expected.
The label is the CVE or the exploit name that the description of the yml gives as a
whole token (no letter, digit or hyphen next to it). Each CVE of the label is a whole
token of that description too, or it is the `cve.*` tag of a rule of the technique
whose title holds the label as whole words, compared without white space, punctuation
and letter case ("Copy Fail" is the word "CopyFail" of "(CopyFail CVE-2026-31431)";
"in" is no word of "Keyring Stuffing"). A label in CVE form must be one of its CVEs
(`--lint`). The check does not prove that the label is the procedure: a generic phrase
that is a whole token of the description, and whole words of the title of a rule with
the listed CVE, still passes. The owner's review of `SOURCES.json`
(`.github/CODEOWNERS`) is the control for that.

**A file that no yml names** (an entry with `unnamed` in `SOURCES.json`) makes no
pair by technique. No yml says that the file shows the technique of its folder, so
no rule must fire on it, also not a rule of that folder: only the benign view reads
it, or a pair that a `fire` declaration makes. The report fails (exit 2) when the yml
of such an entry names the file. [`external/README.md`](external/README.md#files-that-no-yml-names)
gives the form of the entry and the pinned files.

**Rows.** `DATASET` (a file that was read), `FIRE` (a hit on a pinned attack record),
`MISS` (with the nearest record and the items of the rule that it fails, or with the
hits that are on no pinned attack record), `UNPINNED` (a hit on a dataset with no
pinned attack record), `RELATED`, `OTHER-PROCEDURE`, `NOT READ`
(the dataset holds no record of the rule's log source), `QUIET`, `N/A`,
`KNOWN-MISS <ID>`, `DECLARED QUIET, FIRED`, `STALE N/A`, `KNOWN-MISS FIRES`, `STALE`
(a declaration that no longer applies), `EXCLUDED` (a dataset that `SOURCES.json`
leaves out, with the reason, for each rule of its technique and product; a file that
no yml names gives one row, `EXCLUDED  the benign view on <id>`, and no row of a
rule), `BENIGN-VIEW` (a hit of the benign view, below) and
`UNAVAILABLE` (a dataset, or in an online run the LICENSE or the syscall table, that
could not be read). A correlation rule gives its alerts
and the distinct records that are their evidence. The last line is the `Summary`. The
gate puts no value of a record in a row: rows name datasets, rules, lines and the
items of a rule. A row of a declaration or of an excluded file also gives its `why`,
the text that a human wrote in `expectations.json` or `SOURCES.json` (it names event
names, syscalls and permissions, and no identifier of an account, a tenant or a
person). `--explain` also prints, on the console only, the explanation of
`sigma_explain.py` under each `MISS` (with values, in `repr()`).

**Declarations** (`external/expectations.json`, a human decision) change the
expected verdict of one pair: `quiet` (the rule must not fire on a dataset of its own
procedure), `n/a` (another procedure, or not in the capture), `known-miss` (a defect of
the Summary table of [`RULE_DEFECTS.md`](RULE_DEFECTS.md)) and `fire` (a pair that is
not expected must fire). Each one holds the digest of the rule
(`check_sufficiency.detection_digest`) and the sha256 of the dataset. When the rule or
the dataset changes, the declaration is `STALE` and excuses nothing. `--suggest`
prints a draft for each `MISS`; its why starts with `TODO`, which the gate refuses.

**Enforced in CI.** The job `external-records` runs `--enforce` (roadmap item R3b).
On a pull request, the job `sufficiency-ratchet` also runs the gate of the base branch
and then `--base-report` on the head: a same-technique pair that the base read and
that the head gives as `NOT READ`, or does not give, is a `NO LONGER READ` row and
fails that step (exit 1 in each mode). A change of the log source or the product of a
rule takes its pairs away from the gate, and a `MISS` with them; a human decides such
a change, as for each failure of that job. An online run also compares each file of
`excluded` with its pin (sha256 and size; for an `unnamed` entry, its yml must not
name the file): the gate reads no record of such a file, so this is what shows that
the entry names a file of the commit.

**Shadow mode** (a run without `--enforce`). No verdict fails the run (exit 0). A structural fault exits 2 in
every mode: a malformed `SOURCES.json`, `expectations.json` or syscall table, a
declaration for a rule or a dataset that does not exist, a `HASH MISMATCH` (a cached
file of other bytes is deleted), a record count that is not the pin, a line that is
not a record of its format, a key or a value that one SQLite table cannot hold (an
integer outside 64 bits, a NUL character, a lone surrogate, the key `_rowid`, a number
that is not finite, and in a record that a rule reads each other problem of the test of
the table, `sigma_eval.event_problem()`, such as the key `rowid`), keys that differ only
in the letter case of their ASCII letters (as SQLite reads a column name: `Ét` and `ét`
are two keys), records of one log source
with more than 1900 distinct keys (a table holds 2000 columns, less the row id and the
fields that the rules add), a yml at the commit that does not agree with its entry
(also its procedure label and CVEs; for an `unnamed` entry, a yml that names the
file), a cache entry that is not a regular file or
cannot be read, and a run that read no dataset. A run with an error ends its
`Summary` line with `; N error(s)`, and its step summary gives the `ERROR` lines above
the rows. `--enforce` (roadmap item R3b) also exits 1 on a `MISS` without a
declaration, on an `UNPINNED` hit and on a declaration that does not hold, and 2 on an `UNAVAILABLE`
dataset, LICENSE or syscall table.

**Origins and cache.** The gate makes each URL from the pinned full commit and the
path: the data from `media.githubusercontent.com`, the ymls and the LICENSE from
`raw.githubusercontent.com`. It follows no redirect to another scheme or host, reads at
most 50 MB of a file, and checks the sha256 before it parses a byte. A JSON record must
be one record: an object that holds a key two times (the envelope `{"Records": [...]}`
too), two keys that give one field when the record is flattened, and NaN or Infinity
are faults. An integer outside 64 bits is refused when it is parsed, by its length
before its value (Python's `int()` stops at 4300 digits). A file is kept in a cache by
its sha256 (`~/.cache/det-eng/external`, or `--cache DIR`); `--offline` reads only the
cache. A cache entry that is not a regular file (a FIFO, a directory) is a fault: the
gate does not wait on it. CI downloads on each run (about 1.3 MB). Only the job reads
the real datasets: the gate tests build their datasets from sidecar cases, and no
record of `splunk/attack_data` is in this repository.

**Network time.** Each step of a request (the connection, each read) waits at most
15 s, and the network work of a run ends 600 s after it starts: a request after that
is `UNAVAILABLE` and makes no connection, and a request that still runs then is given
up. An origin that answers with HTTP 429, 500, 502, 503 or 504 is asked again after 5,
15 and 30 s (at most four attempts, and no pause that ends after the 600 s). When all four
fail, the file is `UNAVAILABLE`, and each later request of the run gets one attempt. An
origin that does not answer costs one step for each request. A report makes at
most 2 + 32 such requests (the LICENSE, the syscall table and the yml of each of the 32
datasets; a dataset whose yml is `UNAVAILABLE` is not downloaded), so 34 x 15 s =
510 s. The deadline caps a slow origin at 600 s, which leaves 300 s of the 15 minutes
of the job for its other steps (`test_external.py` checks both sums). The name lookup
of a host has no step limit of its own; the deadline covers it too.

```bash
python3 detections/check_external_records.py --lint      # offline: the two files and the syscall table
python3 detections/check_external_records.py             # the report (shadow: no verdict fails)
python3 detections/check_external_records.py --enforce   # fail on a MISS or a declaration that fails
python3 detections/check_external_records.py --rule detections/sigma/T1537/aws_snapshot_or_ami_made_public.yml --explain
python3 detections/check_external_records.py --base-report BASE.json   # fail on a pair that the base report read and this tree does not
python3 detections/check_external_records.py --suggest   # draft declarations
```

**A real-record miss.** A `MISS` of a rule on a dataset of its own procedure is the
one thing that the owner reads. Find its cause with `--explain` and
`sigma_explain.py`. When the rule is wrong, add an entry to `RULE_DEFECTS.md` (its
evidence names the dataset id and its sha256) and propose a `known-miss` declaration.
When the dataset shows another procedure or does not record what the rule reads,
propose an `n/a` declaration. Never edit `detections/external/` to make a rule pass.

**Benign view** (roadmap item R3c). After the pairs, the gate scores each rule, as a
shadow benign slice, on each dataset that it read and whose records go to the log
source of the rule, when the rule and the dataset have no technique in common (no
pair above), or no yml names the file of the dataset, and no sound `fire` declaration
makes them a pair. Each hit pair gives one row. A dataset of another technique gives
`[another technique: <its techniques>; ...]`; a file that no yml names gives its
folder:

```text
BENIGN-VIEW T1537/aws_resource_policy_made_public.yml on T1485/decommissioned_buckets/cloudtrail  2 of 8 record(s) (1 distinct event(s)); evidence line 3, line 4  [no yml names the file; its folder: T1485; triage, not a budget]
```

A pair with no hit gives no row. The line `Benign view: P pair(s) of R rule(s) on D
dataset(s) of another technique or that no yml names: H hit pair(s), E distinct
event(s)` comes before the
`Summary` line, and the JSON report (`--json`) holds the list `benign_view` (one entry
for each hit pair: lines and counts, no value of a record) and its counts
`benign_view_counts`. The datasets are unique by sha256: `SOURCES.json` refuses two
entries of the same bytes. Two records with the same fields and values are one event
(the JSON text of the event with sorted keys): a row gives the distinct events of its
hits, because a file can hold each event two times. An event that the rule hit on an
earlier dataset (by id) is not counted again in `E`, and the row says how many of its
events an earlier dataset gave.

A row of the view is an item for a human to triage: a false positive class of the
rule, or attack data of another technique that the rule fires on with reason. It
never fails a run, also with `--enforce`, and it is never a budget: the gate does not
read or write `benign/scores.json`, a proof sidecar or any other file of
`benign/` and `proof/` (`test_external.py` proves both). The view scores only the pinned datasets:
those that a yml names, and the five CloudTrail files that no yml names
([`external/README.md`](external/README.md#files-that-no-yml-names)). The run of
2026-11-29 gave two rows, both on `T1485/decommissioned_buckets/cloudtrail`; the
same section says why each is a true positive of its rule. Each has a `fire`
declaration since 2026-11-30, so it is a `FIRE` row and the view has no row now.

## Status

All Sigma rules are `status: experimental`. Levels are set by how rare the
syscall is: `high` where it is genuinely unusual (userfaultfd, memfd->execveat,
setns), `medium` where benign software also uses it (splice, raw sockets,
add_key, perf_event_open, io_uring, bpf). Most `medium` rules ship with a
process allowlist (by `comm`, and where it can be forged also by `exe`) and
documented false positives; `io_uring_setup` has none by design. Baseline them
before you alert. An allowlist trusts the binary, not code injected into it
([`RULE_DEFECTS.md`](RULE_DEFECTS.md) L14).
