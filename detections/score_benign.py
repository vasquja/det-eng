#!/usr/bin/env python3
"""
Score every Sigma rule against the benign corpus: the false-positive layer.

The validators are the hard gate: a rule must fire on its emulation and stay
silent on its broken variants (binary, fast, strict). This is the second,
softer layer. It runs every rule over the benign corpus
(detections/benign/slices/, see benign_corpus.py) through the same pySigma
SQLite backend, and reports for each rule:

  hits             alerts the rule raised on benign activity
  rate_per_10k     hits per 10,000 events of the rule's logsource
  actors           who is behind those hits: the first field present of ACTOR_FIELDS
                   for the logsource (auditd exe, else comm; node file events the
                   process Image; Kubernetes audit
                   user.username; Kubernetes CRI the pod's metadata.namespace, not a
                   principal; CloudTrail the session issuer's role ARN before
                   userIdentity.arn, so one role counts once across its sessions;
                   the Azure / GCP caller or principal fields)
  slices           which slices they came from

Budgets set, per rule, how many benign hits are acceptable and whether going over
is a warning (mode "shadow") or a failure (mode "enforce", with --enforce). The
budget of a rule is the `budget` of its proof sidecar
(detections/proof/<technique>/<stem>.proof.yml, the format of detproof): mode,
max_hits, why, and the two decisions of a person, `owner` and `expires` (the last
day on which the budget holds; after it the gate refuses the entry until a person
renews it). DEFAULT (enforce at 0 hits) applies to a rule with no budget.
Every per-rule entry is "enforce" today, so a rule whose hits
on the committed corpus exceed its budget fails CI; "shadow" is for a rule a human
accepts while its corpus is not yet trusted. A budget leaves headroom above
today's hits (see max_hits below), so a rise inside it passes --enforce. On a
pull request --baseline-scores catches that rise instead: it compares the head's
live scores with the base branch's committed scores.json and fails when any rule
present in both raises more hits than on the base (a rule absent from the base is
new, and its budget, enforce at 0 by default, governs it). The failure holds
automerge, so a human decides; fewer hits pass. Raising a budget is a human
decision: it means "this much noise is acceptable", so a budget change needs a
human approval before merge. Set max_hits from the most hits over several seeds of the
synthetic slices (--reseeds 10), not from one seed's exact count, or a routine
version bump of a slice trips the budget. Every entry's `why` starts
"documented noise:" or "rule defect, tracked in detections/RULE_DEFECTS.md
<ID>:" (an ID the tracker's summary lists); any other entry is an error.

A rule is scored against every slice whose product and service match its own
logsource (category counts only when neither side names a service), so adding a
`category:` to a rule cannot move it out of scoring. A rule that no slice reads
is "not scored": --check and --enforce fail unless the `budget` of its proof
sidecar is `unscored: <the reason>` (with an owner and a date), because leaving the false-positive layer is a human
decision like a budget.

The committed snapshot (detections/benign/scores.json) records every rule's
score, so a change that moves a rule's false-positive count shows up in the pull
request diff, and the git history of that file is the trend. --check fails when
the snapshot is stale; --update rewrites it.

A live capture (the kind cluster's pre-emulation audit log, a recorded Linux
benign workload) can be scored with --extra-slice. Extra slices are reported in
shadow mode only and never enter the snapshot. A line of the capture, or an element
of its JSON array, that is JSON and not an object fails the run (exit 1) with an
ERROR line that names the capture and the line, and no rule is scored on the
capture. --extra-logsource names the
capture's logsource as the slice listing prints it: product/service
(kubernetes/audit, the default; linux/auditd), or product/category for a
logsource with no service (linux/file_event, read by category);
product/category=NAME is always a category. When no scored rule reads that
logsource, a warning says so, because the capture then scores nothing and lists
no row. --extra-split-at T splits a
Kubernetes audit capture by requestReceivedTimestamp: <label>-bootstrap (before T,
the cluster's own install traffic) and <label>-workload (at or after T). Each row
shows the rule's corpus budget; only a workload row over it is flagged and warned
(an event with no usable requestReceivedTimestamp counts as workload). A window
with no timed event is warned too, because then the split proves nothing.
Nothing is enforced.

Usage:
    python3 detections/score_benign.py                 # report
    python3 detections/score_benign.py --check         # snapshot is current
    python3 detections/score_benign.py --update        # rewrite the snapshot
    python3 detections/score_benign.py --enforce       # fail on enforce-mode overruns
    python3 detections/score_benign.py --reseeds 10    # most hits over 10 reseeds
    python3 detections/score_benign.py --baseline-scores BASE/detections/benign/scores.json
                                                       # fail on any rule noisier than the base
    python3 detections/score_benign.py --extra-slice /tmp/pre-emulation-audit.log \\
        --extra-logsource kubernetes/audit --extra-label kind-live \\
        --extra-split-at 2026-10-20T18:01:25.454000Z  # bootstrap and workload apart
"""

import argparse
import glob
import json
import os
import re
import sys
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import yaml  # noqa: E402

import benign_corpus  # noqa: E402
import sigma_eval  # noqa: E402
import sigma_explain  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIGMA = os.path.join(REPO, "detections", "sigma")
PROOF = os.path.join(REPO, "detections", "proof")
# The budget of a rule whose proof sidecar holds none: silent on the benign corpus.
DEFAULT = {"mode": "enforce", "max_hits": 0}
DEFECTS = os.path.join(REPO, "detections", "RULE_DEFECTS.md")
SNAPSHOT = os.path.join(benign_corpus.ROOT, "scores.json")
TOP_ACTORS = 10

# Who did it, per logsource: the first field present on a hit event. A logsource
# with no service is keyed by its category (linux / file_event: the node file-event
# rules).
ACTOR_FIELDS = {
    ("linux", "auditd"): ["exe", "comm"],
    ("linux", "file_event"): ["Image"],
    ("kubernetes", "audit"): ["user.username"],
    ("kubernetes", "cri"): ["metadata.namespace"],
    # The session issuer (the role) before the per-session ARN, so one role used by
    # many instances or pods counts as one actor, not one per session.
    ("aws", "cloudtrail"): ["userIdentity.sessionContext.sessionIssuer.arn", "userIdentity.arn",
                            "userIdentity.principalId", "userIdentity.invokedBy",
                            "userIdentity.type"],
    ("azure", "auditlogs"): ["properties.initiatedBy.user.userPrincipalName",
                             "properties.initiatedBy.app.servicePrincipalName",
                             "properties.initiatedBy.app.displayName"],
    ("azure", "signinlogs"): ["properties.userPrincipalName", "properties.servicePrincipalName",
                              "properties.appDisplayName"],
    ("azure", "activitylogs"): ["caller", "identity.claims.name", "identity.claims.appid"],
    # Federated callers (Workload / Workforce Identity Federation, STS token
    # exchange) log no principalEmail, only principalSubject.
    ("gcp", "gcp.audit"): ["protoPayload.authenticationInfo.principalEmail",
                           "protoPayload.authenticationInfo.principalSubject",
                           "protoPayload.authenticationInfo.serviceAccountDelegationInfo"],
}


def actor(event, logsource):
    key = (logsource.get("product"), logsource.get("service") or logsource.get("category"))
    for field in ACTOR_FIELDS.get(key, []):
        if event.get(field) not in (None, ""):
            return str(event[field])
    return "<unknown>"


def reads(slice_logsource, rule_logsource):
    """True if a rule with rule_logsource is scored against a slice with slice_logsource.

    Product and service decide. Category counts only when neither side names a
    service: the compiled query ignores logsource, so an extra `category:` on a
    rule must not take it out of scoring.
    """
    mine, theirs = slice_logsource or {}, rule_logsource or {}
    if mine.get("product") != theirs.get("product"):
        return False
    if mine.get("service") or theirs.get("service"):
        return mine.get("service") == theirs.get("service")
    return mine.get("category") == theirs.get("category")


def rule_key(path):
    return os.path.relpath(path, SIGMA).replace(os.sep, "/")


def load_rules(paths=None):
    rules = []
    for path in paths or sorted(glob.glob(os.path.join(SIGMA, "*", "*.yml"))):
        model = sigma_explain.load(path)
        rules.append({"key": rule_key(path), "path": path, "model": model,
                      "sql": model.sql, "logsource": model.logsource,
                      "level": model.level})
    return rules


def load_budgets():
    """(DEFAULT, {rule key: budget}, {rule key: the `unscored` budget}) from the
    `budget` of each proof sidecar. ValueError: a sidecar that is not a YAML mapping."""
    budgets, exempt = {}, {}
    for path in sorted(glob.glob(os.path.join(PROOF, "*", "*.proof.yml"))):
        rel = os.path.relpath(path, PROOF).replace(os.sep, "/")
        try:
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise ValueError(f"detections/proof/{rel}: not YAML that the gate can read "
                             f"({type(exc).__name__})") from None
        if doc is None:
            continue
        if not isinstance(doc, dict):
            raise ValueError(f"detections/proof/{rel}: the sidecar is not a mapping")
        if "budget" not in doc:
            continue
        key = rel[:-len(".proof.yml")] + ".yml"
        budget = doc["budget"]
        if isinstance(budget, dict) and "unscored" in budget:
            exempt[key] = budget
        else:
            budgets[key] = budget
    return dict(DEFAULT), budgets, exempt


def _decision_problems(key, b, today):
    """A budget is a decision of a person: it names its owner and its last day."""
    problems = []
    owner = b.get("owner")
    if not isinstance(owner, str) or not owner.strip():
        problems.append(f"{key}: no owner (the person or team that accepts the noise)")
    expires = b.get("expires")
    if isinstance(expires, datetime) or not isinstance(expires, (str, date)):
        problems.append(f"{key}: no expires (a date, YYYY-MM-DD)")
        return problems
    try:
        last = expires if isinstance(expires, date) else date.fromisoformat(expires)
    except ValueError:
        problems.append(f"{key}: expires must be a date, YYYY-MM-DD")
        return problems
    if last < today:
        problems.append(f"{key}: the budget expired on {last.isoformat()}: a person renews "
                        "it (a new expires) or the rule gets quiet")
    return problems


def exempt_problems(exempt, today=None):
    """Each `unscored` budget: a reason, an owner and a date that has not passed."""
    today = today or date.today()
    problems = []
    for key, b in sorted(exempt.items()):
        why = b.get("unscored")
        if not isinstance(why, str) or not why.strip():
            problems.append(f"{key}: unscored needs a why (a non-empty string)")
        problems += _decision_problems(key, b, today)
    return problems


_DEFECT_WHY = re.compile(r"rule defect, tracked in detections/RULE_DEFECTS\.md ([A-Z]\d+):")


def budget_problems(budgets, today=None):
    """Each per-rule entry: a known mode, an integer max_hits, a why that names
    its class: 'documented noise:' or 'rule defect, tracked in
    detections/RULE_DEFECTS.md <ID>:' with an ID that the tracker's summary lists,
    an owner, and a date that has not passed."""
    today = today or date.today()
    try:
        with open(DEFECTS, encoding="utf-8") as fh:
            tracked = set(re.findall(r"^\| \[([A-Z]\d+)\]\(", fh.read(), re.M))
    except OSError:
        tracked = set()
    problems = []
    for key, b in sorted(budgets.items()):
        if not isinstance(b, dict):
            problems.append(f"{key}: budget is not a mapping")
            continue
        if b.get("mode") not in ("enforce", "shadow"):
            problems.append(f"{key}: mode must be 'enforce' or 'shadow'")
        if not isinstance(b.get("max_hits"), int) or isinstance(b.get("max_hits"), bool) \
                or b["max_hits"] < 0:
            problems.append(f"{key}: max_hits must be a non-negative integer")
        why = b.get("why")
        why = why.strip() if isinstance(why, str) else ""
        m = _DEFECT_WHY.match(why)
        if m and m.group(1) not in tracked:
            problems.append(f"{key}: why cites RULE_DEFECTS.md {m.group(1)}, which the "
                            "tracker's summary table does not list")
        elif not m and not why.startswith("documented noise:"):
            problems.append(f"{key}: why must start 'documented noise:' or 'rule defect, "
                            "tracked in detections/RULE_DEFECTS.md <ID>:'")
        problems += _decision_problems(key, b, today)
    return problems


def budget_for(key, default, budgets):
    b = dict(default)
    b.update(budgets.get(key, {}))
    return b


class SliceError(Exception):
    """A slice whose events one event table cannot hold (sigma_eval.event_problem():
    two keys of one event that give one field, two keys that differ only in the letter
    case of their ASCII letters, a key that hides a row id that the queries read, a
    value that SQLite does not hold as it is). The text names the slice, the event and
    the keys."""


def check_slices(slices):
    """Raises SliceError for the first event of the slices that one event table cannot
    hold (sigma_eval.event_problem(), the test of the table itself), also in a slice
    that no rule reads. Keys of two events that differ only in letter case share one
    column."""
    for s in slices:
        for i, event in enumerate(s.events):
            problem = sigma_eval.event_problem(event)
            if problem:
                raise SliceError(f"the slice {s.id} v{s.version} "
                                 f"({os.path.relpath(s.path, REPO)}), event {i + 1} of "
                                 f"{len(s.events)}: {problem[1]}")


def score(rules, slices):
    """{rule key: score dict} over the given slices, plus a few example hits.

    Raises SliceError for a slice that one event table cannot hold (check_slices()),
    also when no rule reads it."""
    check_slices(slices)
    scores, examples = {}, {}
    for s in slices:
        readers = [r for r in rules if reads(s.logsource, r["logsource"])]
        if not readers:
            continue
        table = sigma_eval.EventTable(s.events)
        for r in readers:
            sc = scores.setdefault(r["key"], {"events": 0, "hits": 0, "actors": {},
                                              "slices": {}})
            sc["events"] += len(s.events)
            hits = table.hit_indices(r["sql"])
            sc["slices"][s.id] = len(hits)
            sc["hits"] += len(hits)
            for hit in hits:
                who = actor(s.events[hit[0]], r["logsource"])
                sc["actors"][who] = sc["actors"].get(who, 0) + 1
            if hits:
                examples.setdefault(r["key"], []).append((s, [s.events[i] for i in hits[0]]))
    for sc in scores.values():
        sc["rate_per_10k"] = round(sc["hits"] * 10000 / sc["events"], 2) if sc["events"] else 0.0
        top = sorted(sc["actors"].items(), key=lambda kv: (-kv[1], kv[0]))
        sc["distinct_actors"] = len(top)
        sc["actors"] = dict(top[:TOP_ACTORS])
    return scores, examples


def reseeded(s, k):
    """Slice s expanded at version v+k from a copy of its spec (a recorded slice as is)."""
    if s.fidelity != "synthetic" or not k:
        return s
    spec = dict(s.spec, version=s.version + k)
    return benign_corpus.Slice(spec, s.path, benign_corpus.expand(spec))


def reseed_max(rules, slices, n):
    """{rule key: most hits} over the committed corpus and n reseeds of each synthetic slice.

    Every synthetic slice is expanded again at versions v+1..v+n (the committed specs are
    not touched). A rule's figure is the most hits it raises with every slice at the same
    offset, or with any one slice bumped alone, so a budget set from it holds across a
    routine version bump, where one seed's exact count would not.
    """
    per = {}  # rule key -> slice id -> [hits at v, v+1, ..., v+n]
    for s in slices:
        for k in range(n + 1):
            for key, sc in score(rules, [reseeded(s, k)])[0].items():
                per.setdefault(key, {}).setdefault(s.id, [0] * (n + 1))[k] = sc["hits"]
    most = {}
    for key, by_slice in per.items():
        now = sum(h[0] for h in by_slice.values())
        together = max(sum(h[k] for h in by_slice.values()) for k in range(n + 1))
        alone = max(now - h[0] + h[k] for h in by_slice.values() for k in range(n + 1))
        most[key] = max(together, alone)
    return most


def snapshot(scores, slices):
    return {
        "_doc": "Generated by detections/score_benign.py --update. Do not edit by hand.",
        "corpus_digest": benign_corpus.corpus_digest(slices),
        "slices": {s.id: {"version": s.version, "fidelity": s.fidelity,
                          "logsource": s.logsource, "events": len(s.events),
                          "digest": s.digest} for s in slices},
        "rules": {k: {"events": v["events"], "hits": v["hits"],
                      "rate_per_10k": v["rate_per_10k"],
                      "distinct_actors": v["distinct_actors"], "actors": v["actors"],
                      "slices": dict(sorted(v["slices"].items()))}
                  for k, v in sorted(scores.items())},
    }


def diff_snapshots(old, new):
    lines = []
    if old.get("corpus_digest") != new.get("corpus_digest"):
        lines.append("corpus changed:")
        for sid in sorted(set(old.get("slices", {})) | set(new.get("slices", {}))):
            a, b = old.get("slices", {}).get(sid), new.get("slices", {}).get(sid)
            if a != b:
                lines.append(f"  slice {sid}: "
                             f"{'(new)' if a is None else 'v%s %s events' % (a['version'], a['events'])}"
                             f" -> {'(removed)' if b is None else 'v%s %s events' % (b['version'], b['events'])}")
    for key in sorted(set(old.get("rules", {})) | set(new.get("rules", {}))):
        a, b = old.get("rules", {}).get(key), new.get("rules", {}).get(key)
        if a == b:
            continue
        if a is None or b is None:
            lines.append(f"  {key}: {'(new)' if a is None else 'hits %s' % a['hits']} -> "
                         f"{'(not scored)' if b is None else 'hits %s' % b['hits']}")
        else:
            lines.append(f"  {key}: hits {a['hits']} -> {b['hits']}, "
                         f"rate/10k {a['rate_per_10k']} -> {b['rate_per_10k']}, "
                         f"actors {a['distinct_actors']} -> {b['distinct_actors']}")
    return lines


def load_baseline(path):
    """The base branch's scores.json, or a ValueError saying why it cannot be used.

    Fails closed: an unreadable file, bad JSON, or a document that is not a scores
    snapshot (no non-empty `rules` map of entries with an integer `hits`) is an error,
    never an empty baseline that every rule would pass.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    rules = doc.get("rules") if isinstance(doc, dict) else None
    if not isinstance(rules, dict) or not rules:
        raise ValueError(f"{path} has no `rules` map of rule scores")
    for key, sc in rules.items():
        hits = sc.get("hits") if isinstance(sc, dict) else None
        actors = sc.get("actors", {}) if isinstance(sc, dict) else None
        if not isinstance(hits, int) or isinstance(hits, bool) or hits < 0 \
                or not isinstance(actors, dict):
            raise ValueError(f"{path}: rule {key!r} has no non-negative integer `hits` "
                             "and `actors` map")
    return doc


def baseline_rises(base, scores):
    """[(key, base score, head score)] for every rule scored on both sides whose hits rose."""
    rises = []
    for key, sc in sorted(scores.items()):
        old = base["rules"].get(key)
        if old is not None and sc["hits"] > old["hits"]:
            rises.append((key, old, sc))
    return rises


def grown_actors(old, new):
    """The head's top actors that are new or have more hits than on the base."""
    was = old.get("actors", {})
    return [f"{a} x{n}" + (f" (was {was[a]})" if a in was else " (new)")
            for a, n in new["actors"].items() if n > was.get(a, 0)]


def extra_logsource(text, rules):
    """The logsource that --extra-logsource names, as a slice logsource.

    PRODUCT/NAME is written as the slice listing prints a slice: its service, else
    its category. NAME is a service (kubernetes/audit, linux/auditd), unless no rule
    in rules reads it as a service of PRODUCT and some rule reads it as a category
    (linux/file_event: the node file-event rules name no service).
    PRODUCT/category=NAME is always a category.
    """
    product, _, name = text.partition("/")
    if name.startswith("category="):
        return {"product": product, "category": name[len("category="):]}
    as_service = {"product": product, "service": name}
    as_category = {"product": product, "category": name}
    if not any(reads(as_service, r["logsource"]) for r in rules) \
            and any(reads(as_category, r["logsource"]) for r in rules):
        return as_category
    return as_service


class CaptureError(Exception):
    """A live capture (--extra-slice) that the loader cannot read, or whose events
    are not all events that one event table can hold. The text names the capture,
    and the line or the element of the array when there is one."""


def load_extra(path, logsource, label):
    """A live capture as a slice with this logsource: JSONL raw events (or one JSON array).

    A line ends at a line break of the file: a line feed, or a carriage return alone
    (U+2028 in a JSON string is a character of the line). A capture can cut only the
    end of its last line: the text after the last line break is skipped when it is
    cut JSON, also when the cut splits a character of UTF-8 at its end (_cut(): the
    rule of cut_line() of the reader of the Kubernetes validators). Raises
    CaptureError for a capture that is a directory or cannot be read, for the first
    line with other bytes that are not UTF-8 or that starts with the byte order mark
    of UTF-8, for the first other line that json refuses (NUL bytes or U+200B in an
    event, an event with more text after it on its line, a cut line before other lines;
    when no line before it is JSON, the capture is one document, and the error of the
    document names its place), for JSON that the gate cannot read (too deep for json or for
    flatten(), a number with too many digits: the first such line, or the document),
    and for the first line, or element of the array, that is JSON and not an object
    (`[]` in a line of a log), that holds an object with one key two times (json keeps
    only the last value), or that is an event that one event table cannot hold
    (sigma_eval.event_problem(): two keys that give one field, as {"a.b": 1, "a":
    {"b": 2}} does, two keys that differ only in the letter case of their
    ASCII letters, ...).
    """
    if os.path.isdir(path):
        raise CaptureError(f"the live capture {path} is a directory, not a file")
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as fh:
            text = fh.read()
    except OSError as e:
        raise CaptureError(f"the live capture {path} cannot be read "
                           f"({e.strerror or e})") from None
    # A line ends at a line break of the file (the reader of the Kubernetes validators
    # reads the same capture so): str.splitlines() also ends one at U+0085, U+2028 and
    # U+2029, which a JSON string may hold as they are. open() gives a carriage return
    # alone, and with a line feed, as a line feed, so the last element of `lines` is
    # the text after the last line break: the last line without its line end.
    lines = text.split("\n")
    for n, line in enumerate(lines, 1):
        bad = next((i for i, ch in enumerate(line) if 0xDC80 <= ord(ch) <= 0xDCFF), None)
        if bad is not None:
            if n == len(lines) and _cut(line):
                # A cut inside a character of UTF-8 at the very end of the capture: the
                # gate drops only the bytes of that character, and then reads the
                # capture as it reads a cut on another byte.
                line = lines[-1] = sigma_eval.utf8_cut(line)
                text = "\n".join(lines)
            else:
                raise CaptureError(f"the live capture {path}, line {n}: bytes that are not "
                                   f"UTF-8 (the byte 0x{ord(line[bad]) - 0xDC00:02x} at "
                                   f"character {bad + 1} of the line)")
        # json refuses a line that starts with the byte order mark: the mark is an
        # error at the start of each line (two captures joined hold it at a later line
        # too), with a text that names it.
        if line.strip().startswith("\ufeff"):
            raise CaptureError(f"the live capture {path}, line {n}: the line starts with the "
                               "byte order mark of UTF-8 (EF BB BF)")
    try:
        doc = json.loads(text, object_pairs_hook=sigma_eval.pairs)
        raw = doc if isinstance(doc, list) else [doc]
        where = ([f"element {n} of the array" for n in range(1, len(raw) + 1)]
                 if isinstance(doc, list) else ["line 1"])
    except (ValueError, RecursionError) as whole:  # a JSONDecodeError is a ValueError
        raw, where = [], []
        for n, line in enumerate(lines, 1):
            line = line.strip()
            if line:
                try:
                    raw.append(json.loads(line, object_pairs_hook=sigma_eval.pairs))
                    where.append(f"line {n}")
                except json.JSONDecodeError as e:
                    if n == len(lines) and _cut(lines[n - 1]):
                        continue        # the last line, cut by the capture
                    if raw:
                        text = lines[n - 1]
                        at = e.colno + len(text) - len(text.lstrip())
                        raise CaptureError(f"the live capture {path}, line {n}: "
                                           f"{_not_json(e, at, text, n == len(lines))}") from None
                    # No line before it is JSON: the capture is one document with an
                    # error, and the error of the document names its place.
                    if isinstance(whole, json.JSONDecodeError):
                        raise CaptureError(f"the live capture {path}, line {whole.lineno}: "
                                           f"{_not_json(whole, whole.colno)}") from None
                    raise CaptureError(f"the live capture {path}: "
                                       f"{_cannot_read(whole)}") from None
                except (ValueError, RecursionError) as e:
                    raise CaptureError(f"the live capture {path}, line {n}: "
                                       f"{_cannot_read(e)}") from None
    bad = [(at, event) for at, event in zip(where, raw) if not isinstance(event, dict)]
    if bad:
        at, event = bad[0]
        kind = ("null" if event is None else "true" if event is True else "false"
                if event is False else {list: "a list", str: "a string"}.get(type(event),
                                                                             "a number"))
        raise CaptureError(f"the live capture {path}, {at}: JSON that is not an object "
                           f"({kind})"
                           + (f", and {len(bad) - 1} more event(s) that are not objects"
                              if len(bad) > 1 else ""))
    for at, event in zip(where, raw):
        key = sigma_eval.key_twice(event)
        if key is not None:
            raise CaptureError(f"the live capture {path}, {at}: {sigma_eval.twice_text(key)}")
        try:
            problem = sigma_eval.event_problem(sigma_eval.flatten(event))
        except RecursionError as e:
            raise CaptureError(f"the live capture {path}, {at}: {_cannot_read(e)}") from None
        if problem:
            raise CaptureError(f"the live capture {path}, {at}: an event that one event table "
                               f"cannot hold: {problem[1]}")
    spec = {"id": label, "version": 0, "logsource": dict(logsource), "fidelity": "recorded"}
    return benign_corpus.Slice(spec, path, raw)


def _cannot_read(error):
    """The text of a problem of JSON that json.loads() or flatten() cannot read (the
    words of the reader of the Kubernetes validators)."""
    text = str(error).split("\n")[0]
    return (f"JSON that the gate cannot read ({type(error).__name__}: "
            + (text if len(text) <= 100 else text[:100] + "...") + ")")


def _cut(line):
    """True when `line`, the last line of a capture without its line end, is a line
    that the capture cut: its text without the white space at its start is cut JSON
    (sigma_eval.cut_json()), after the start of a character of UTF-8 at its very end
    (sigma_eval.utf8_cut()). White space at its end stays. This is the rule of
    cut_line() of the reader of the Kubernetes validators."""
    line = sigma_eval.utf8_cut(line)
    return line is not None and sigma_eval.cut_json(line.lstrip())


def _not_json(error, at, line="", last=False):
    """The text of a line that json refuses (the words of the reader of the Kubernetes
    validators): `error` is the json.JSONDecodeError, `at` the character of the error
    in its line (from 1), `line` the line of a capture of JSON lines as the capture
    holds it (empty for the error of one document), and `last` is True for the last
    line, which has no line end."""
    why = f"not JSON ({error.msg}, at character {at})"
    if line.lstrip().startswith("{") and last:
        why += "; the line is not the start of one JSON object, so a capture did not cut it"
    elif line.lstrip().startswith("{"):
        why += ("; a capture can cut only the last line of a log, and a cut line has no "
                "line feed")
    return why


# RFC 3339 date-time (section 5.6) with seconds and a zone; "T", "t" or a space between.
_RFC3339 = re.compile(r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?"
                      r"(?:([Zz])|([+-])(\d{2}):(\d{2}))", re.ASCII)


def audit_time(text):
    """An RFC 3339 time with a zone as an aware datetime in UTC, else None.

    The audit log writes requestReceivedTimestamp as a MicroTime in UTC
    (2026-10-20T18:01:25.454000Z, apimachinery RFC3339Micro); an unset one is null.
    Only the RFC 3339 form is accepted: a time with no zone, no seconds or another
    ISO 8601 form (a week date, the basic format) cannot be placed against the split
    with certainty, so it is None too. So is a time that is out of the datetime range
    in UTC (0001-01-01T00:00:00+01:00). A fraction keeps its first six digits (the
    microseconds that a MicroTime holds); the digits after them are dropped.
    """
    if not isinstance(text, str):
        return None
    m = _RFC3339.fullmatch(text.strip())
    if not m:
        return None
    year, month, day, hour, minute, second, frac, utc, sign, oh, om = m.groups()
    if not utc and (int(oh) > 23 or int(om) > 59):  # time-numoffset: 00-23 ":" 00-59
        return None
    try:
        zone = timezone.utc if utc else timezone(
            (1 if sign == "+" else -1) * timedelta(hours=int(oh), minutes=int(om)))
        return datetime(int(year), int(month), int(day), int(hour), int(minute), int(second),
                        int((frac or "0")[:6].ljust(6, "0")), tzinfo=zone).astimezone(timezone.utc)
    except (ValueError, OverflowError):  # month 13, hour 24, second 60; out of range in UTC
        return None


def split_time(text):
    """argparse type of --extra-split-at."""
    when = audit_time(text)
    if when is None:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not an RFC 3339 time with seconds and a zone "
            "(e.g. 2026-10-20T18:01:25.454000Z)")
    return when


def stamp(when):
    """An aware datetime in the audit log's form (UTC, microseconds)."""
    u = when.astimezone(timezone.utc)
    return f"{u.year:04d}-{u:%m-%dT%H:%M:%S.%f}Z"  # %Y does not pad a year under 1000


def received_at(event):
    """The usable requestReceivedTimestamp of an audit event, else None."""
    return audit_time(event.get("requestReceivedTimestamp")) if isinstance(event, dict) else None


def split_extra(extra, cut):
    """(<label>-bootstrap, <label>-workload, untimed) of a live Kubernetes audit capture.

    Bootstrap holds the events received before cut (requestReceivedTimestamp < cut),
    workload the rest. An event with no usable requestReceivedTimestamp (missing,
    null, not a string, or not an RFC 3339 time with a zone) goes to the workload
    part, the part that warns, so such an event never hides a hit in the bootstrap
    part; `untimed` counts those events.
    """
    before, after, untimed = [], [], 0
    for e in extra.raw:
        when = received_at(e)
        if when is None:
            untimed += 1
        (before if when is not None and when < cut else after).append(e)
    parts = [benign_corpus.Slice(dict(extra.spec, id=f"{extra.id}-{name}"), extra.path, raw)
             for name, raw in (("bootstrap", before), ("workload", after))]
    return parts[0], parts[1], untimed


def annotate(level, message):
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::{level} title=benign-corpus::{message}")


def main():
    ap = argparse.ArgumentParser(description="Score every rule against the benign corpus.")
    ap.add_argument("rules", nargs="*", help="rule files (default: all)")
    ap.add_argument("--check", action="store_true", help="fail if scores.json is stale")
    ap.add_argument("--update", action="store_true", help="rewrite scores.json")
    ap.add_argument("--enforce", action="store_true",
                    help="fail when a rule in enforce mode exceeds its budget")
    ap.add_argument("--extra-slice", help="also score a live capture (JSONL), shadow only")
    ap.add_argument("--extra-logsource", default="kubernetes/audit",
                    help="logsource of --extra-slice as the slice listing prints it: "
                         "product/service, or product/category for a logsource with no "
                         "service (linux/file_event); product/category=NAME is always a "
                         "category (default kubernetes/audit). If no rule reads it, a "
                         "warning says so")
    ap.add_argument("--extra-label", default="live-capture", help="name for --extra-slice")
    ap.add_argument("--extra-split-at", type=split_time, metavar="RFC3339",
                    help="split a kubernetes/audit --extra-slice at this RFC 3339 time (with "
                         "seconds and a zone): events with requestReceivedTimestamp before it "
                         "are scored as <label>-bootstrap, the rest (and events with no usable "
                         "time) as <label>-workload; only workload rows over the rule's corpus "
                         "budget are flagged and warned, and so is an empty window (shadow)")
    ap.add_argument("--markdown", help="append a markdown report to this file")
    ap.add_argument("--json", help="write the full report as JSON to this file")
    ap.add_argument("--examples", type=int, default=1,
                    help="explained example hits to print per rule (default 1)")
    ap.add_argument("--reseeds", type=int, default=0, metavar="N",
                    help="also report each rule's most hits over the committed corpus and N "
                         "reseeds of every synthetic slice: the basis for a budget's max_hits")
    ap.add_argument("--baseline-scores", metavar="FILE",
                    help="the base branch's committed scores.json: fail when a rule scored in "
                         "both raises more hits now than in FILE (a rise inside its budget "
                         "then waits for a human); an unreadable FILE fails")
    args = ap.parse_args()
    if args.extra_split_at is not None and (not args.extra_slice
                                            or args.extra_logsource != "kubernetes/audit"):
        ap.error("--extra-split-at splits a --extra-slice on requestReceivedTimestamp, so it "
                 "needs --extra-slice with --extra-logsource kubernetes/audit")

    base = None
    if args.baseline_scores:
        if args.rules:
            print("ERROR: --baseline-scores compares every rule; do not pass rule paths.")
            return 1
        try:
            base = load_baseline(args.baseline_scores)
        except ValueError as exc:
            print(f"ERROR: --baseline-scores: {exc}")
            return 1

    rules = load_rules(args.rules or None)
    every = load_rules() if args.rules else rules
    try:
        slices = benign_corpus.load_corpus()
    except ValueError as exc:   # a slice that load_slice() refuses
        print(f"ERROR: the benign corpus: {exc}. No rule is scored on the benign corpus.")
        return 1
    try:
        default, budgets, exempt = load_budgets()
    except ValueError as exc:
        print(f"ERROR: the proof sidecars: {exc}. No rule is scored on the benign corpus.")
        return 1
    unknown = sorted((set(budgets) | set(exempt)) - {r["key"] for r in every})
    if unknown:
        print("ERROR: a proof sidecar (detections/proof/) holds a budget for rule(s) that do "
              f"not exist: {', '.join(unknown)}")
        return 1
    bad_exempt = exempt_problems(exempt)
    if bad_exempt:
        print("ERROR: `unscored` budgets of the proof sidecars are malformed:\n  "
              + "\n  ".join(bad_exempt))
        return 1
    bad_budgets = budget_problems(budgets)
    if bad_budgets:
        print("ERROR: budgets of the proof sidecars (detections/proof/) are malformed:\n  "
              + "\n  ".join(bad_budgets))
        return 1
    exempt = {key: b["unscored"] for key, b in exempt.items()}
    try:
        scores, examples = score(rules, slices)
    except SliceError as exc:
        print(f"ERROR: {exc}. No rule is scored on the benign corpus.")
        return 1

    print(f"Benign corpus: {len(slices)} slice(s), "
          f"{sum(len(s.events) for s in slices)} event(s), digest "
          f"{benign_corpus.corpus_digest(slices)[:12]}")
    for s in slices:
        print(f"  {s.id:<38} v{s.version}  {s.fidelity:<9} "
              f"{s.logsource.get('product')}/{s.logsource.get('service') or s.logsource.get('category')}"
              f"  {len(s.events)} event(s)")
    print()

    rows, over_enforce, over_shadow, unscored = [], [], [], []
    for r in rules:
        sc = scores.get(r["key"])
        b = budget_for(r["key"], default, budgets)
        if sc is None:
            unscored.append(r["key"])
            continue
        over = sc["hits"] > b.get("max_hits", 0) or (
            "max_rate_per_10k" in b and sc["rate_per_10k"] > b["max_rate_per_10k"])
        status = "ok" if not over else ("OVER" if b["mode"] == "enforce" else "over")
        rows.append((r, sc, b, status))
        if over:
            (over_enforce if b["mode"] == "enforce" else over_shadow).append((r, sc, b))

    width = max((len(r["key"]) for r, *_ in rows), default=10)
    print(f"{'rule':<{width}}  {'level':<13} {'mode':<7} {'events':>7} {'hits':>5} "
          f"{'per10k':>7} {'budget':>6}  status  actors")
    for r, sc, b, status in rows:
        actors = ", ".join(f"{a} x{n}" for a, n in list(sc["actors"].items())[:3])
        more = sc["distinct_actors"] - min(3, len(sc["actors"]))
        print(f"{r['key']:<{width}}  {str(r['level']):<13} {b['mode']:<7} {sc['events']:>7} "
              f"{sc['hits']:>5} {sc['rate_per_10k']:>7} {b.get('max_hits', 0):>6}  {status:<6}  "
              f"{actors}{f' (+{more} more)' if more > 0 else ''}")
    unexempt = [k for k in unscored if k not in exempt]
    stale_exempt = sorted(k for k in exempt if k in scores)
    if unscored:
        print(f"\nNot scored (no benign slice for their logsource): {len(unscored)} rule(s)")
        for key in unscored:
            print(f"  {key}  " + (f"exempt: {exempt[key]}" if key in exempt
                                  else "NOT EXEMPT (no `unscored` budget in its proof sidecar)"))

    if args.reseeds:
        try:
            most = reseed_max(rules, slices, args.reseeds)
        except SliceError as exc:
            print(f"\nERROR: {exc} (a reseed). No rule is scored on the reseeds.")
            return 1
        print(f"\nMost hits over the committed corpus and {args.reseeds} reseed(s) of every "
              "synthetic slice (set max_hits from this, not from one seed's count):")
        for r, sc, b, status in rows:
            m = most.get(r["key"], 0)
            if m or sc["hits"]:
                low = "  (budget below it)" if b.get("max_hits", 0) < m else ""
                print(f"  {r['key']:<{width}}  {b['mode']:<7} hits {sc['hits']:>5}  "
                      f"most {m:>5}  budget {b.get('max_hits', 0):>5}{low}")

    if args.examples:
        for r, sc, b, status in rows:
            if not sc["hits"]:
                continue
            for s, hit in examples.get(r["key"], [])[:args.examples]:
                print(f"\n{r['key']}: example benign hit in slice {s.id} "
                      f"(actor {actor(hit[0], r['logsource'])})")
                if r["model"].is_correlation:
                    print(f"  correlation alert over {len(hit)} event(s)")
                else:
                    for line in sigma_explain.explain_hit(r["model"], hit[0]):
                        print("  " + line)

    extra_parts = []  # [(part, compared, [(rule key, score, corpus budget, over it)])]
    split, untimed, empty, timed = args.extra_split_at, 0, {}, {}  # empty: {part: why}
    cut = "" if split is None else stamp(split)
    unread = None  # why no scored rule reads the live capture
    if args.extra_slice:
        try:
            extra = load_extra(args.extra_slice, extra_logsource(args.extra_logsource, every),
                               args.extra_label)
        except CaptureError as exc:
            print(f"\nERROR: {exc}. No rule is scored on the live capture.")
            return 1
        # A logsource that no rule reads scores nothing and lists no row, which looks
        # like a clean capture. Say so, with the logsources that the rules do read.
        if not any(reads(extra.logsource, r["logsource"]) for r in rules):
            known = sorted({f"{r['logsource'].get('product')}/"
                            f"{r['logsource'].get('service') or r['logsource'].get('category')}"
                            for r in rules})
            unread = (f"no scored rule reads --extra-logsource {args.extra_logsource}, so the "
                      f"live capture {extra.id} scores nothing. The scored rules read: "
                      f"{', '.join(known) or 'nothing'} (shadow)")
            print(f"\nWARNING: {unread}")
            annotate("warning", unread)
        parts = [(extra, False)]
        if split is not None:
            boot, work, untimed = split_extra(extra, split)
            parts = [(boot, False), (work, True)]
            print(f"\nLive capture {extra.id} ({len(extra.events)} event(s)) split at {cut} "
                  f"(requestReceivedTimestamp): {len(boot.events)} bootstrap, "
                  f"{len(work.events)} workload event(s)"
                  + (f" ({untimed} with no usable requestReceivedTimestamp: missing, null, "
                     "or not an RFC 3339 time with a zone; counted as workload)"
                     if untimed else ""))
            # A window with no timed event means the split point is outside the capture
            # (BENIGN_START written too late or too early, or a workload that did nothing):
            # every hit then sits in one window, so the split proves nothing. Say so.
            times = sorted(t for t in map(received_at, extra.raw) if t is not None)
            span = (f"first at {stamp(times[0])}, last at {stamp(times[-1])}" if times
                    else "no event has a usable requestReceivedTimestamp")
            timed = {boot.id: len(boot.raw), work.id: len(work.raw) - untimed}
            for part, side in ((boot, "before"), (work, "at or after")):
                if not timed[part.id]:
                    msg = (f"--extra-split-at {cut} left {part.id} with no timed event: no "
                           f"event in {extra.id} was received {side} it ({span}). The split "
                           "proves nothing; check BENIGN_START (shadow)")
                    empty[part.id] = msg
                    print(f"WARNING: {msg}")
                    annotate("warning", msg)
        for part, compared in parts:
            xscores, _ = score(rules, [part])
            print(f"\nLive capture {part.id} ({args.extra_logsource}, "
                  f"{len(part.events)} event(s)) - shadow only"
                  + (", compared with each rule's corpus budget:" if compared else ":"))
            prows = []
            for key, sc in sorted(xscores.items(), key=lambda kv: (-kv[1]["hits"], kv[0])):
                actors = ", ".join(f"{a} x{n}" for a, n in list(sc["actors"].items())[:3])
                cap = budget_for(key, default, budgets).get("max_hits", 0)
                over = compared and sc["hits"] > cap
                print(f"  {key:<{width}} hits {sc['hits']:>5}  per10k {sc['rate_per_10k']:>8}  "
                      f"budget {cap:>4}{'  OVER corpus budget' if over else ''}  {actors}")
                prows.append((key, sc, cap, over))
                # Unsplit, every hit warns. Split, only a workload rule over its corpus
                # budget warns: bootstrap hits are install-once traffic, reported only.
                if over:
                    annotate("warning", f"{key} fired {sc['hits']} time(s) on the live benign "
                             f"capture {part.id}, over its corpus budget of {cap} (shadow)")
                elif sc["hits"] and split is None:
                    annotate("warning", f"{key} fired {sc['hits']} time(s) on the live benign "
                             f"capture {part.id} (shadow)")
            extra_parts.append((part, compared, prows))
            if compared:
                print(f"  {sum(1 for *_, over in prows if over)} rule(s) over their corpus "
                      f"budget on {part.id} (shadow: warned, never enforced)"
                      + ("; the window holds no timed event, see the WARNING above."
                         if part.id in empty else "."))

    for r, sc, b in over_shadow:
        annotate("warning", f"{r['key']} fired {sc['hits']} time(s) on the benign corpus "
                 f"(budget {b.get('max_hits', 0)}, shadow mode)")
    for r, sc, b in over_enforce:
        annotate("error", f"{r['key']} fired {sc['hits']} time(s) on the benign corpus "
                 f"(budget {b.get('max_hits', 0)}, enforce mode)")

    snap = snapshot(scores, slices) if not args.rules else None
    if args.json:
        # extra: {rule key: score} unsplit; {part: {rule key: score}} split.
        xjson = {part.id: {k: sc for k, sc, *_ in prows} for part, _, prows in extra_parts}
        if split is None:
            xjson = next(iter(xjson.values()), {})
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"snapshot": snap or snapshot(scores, slices),
                       "unscored": unscored,
                       "unscored_not_exempt": unexempt,
                       "over_budget": {"enforce": [r["key"] for r, *_ in over_enforce],
                                       "shadow": [r["key"] for r, *_ in over_shadow]},
                       "extra": xjson,
                       "extra_split": None if split is None else {
                           "at": cut, "untimed": untimed,
                           "events": {part.id: len(part.raw) for part, *_ in extra_parts},
                           "timed": timed, "empty": list(empty),
                           "over_corpus_budget": [k for _, compared, prows in extra_parts
                                                  if compared for k, *_, over in prows if over]}},
                      fh, indent=2, sort_keys=True)
    if args.markdown:
        with open(args.markdown, "a", encoding="utf-8") as fh:
            fh.write("## Benign corpus false-positive scores\n\n")
            fh.write(f"{len(slices)} slice(s), {sum(len(s.events) for s in slices)} event(s). "
                     "Shadow-mode overruns warn; enforce-mode overruns fail.\n\n")
            fh.write("| rule | level | mode | events | hits | per 10k | budget | status | top actors |\n")
            fh.write("|---|---|---|---:|---:|---:|---:|---|---|\n")
            for r, sc, b, status in rows:
                actors = "; ".join(f"`{a}` x{n}" for a, n in list(sc["actors"].items())[:3])
                fh.write(f"| `{r['key']}` | {r['level']} | {b['mode']} | {sc['events']} | "
                         f"{sc['hits']} | {sc['rate_per_10k']} | {b.get('max_hits', 0)} | "
                         f"{status} | {actors} |\n")
            if unscored:
                fh.write(f"\nNot scored (no slice for their logsource): "
                         f"{', '.join(f'`{k}`' + ('' if k in exempt else ' (NOT EXEMPT)') for k in unscored)}\n")
            for part, compared, prows in extra_parts:
                fh.write(f"\n### Live capture `{part.id}` (shadow)\n\n")
                if unread:  # the same text as the log
                    fh.write(f"**WARNING:** {unread}.\n\n")
                if part.id in empty:  # the same cause and times as the text log
                    fh.write(f"**WARNING:** {empty[part.id]}.\n\n")
                if split is not None and not compared:
                    fh.write(f"{len(part.events)} event(s) received before {cut} (the cluster "
                             "bootstrap). Reported only: each row shows the rule's corpus "
                             "budget for reference, and no row is flagged or warned.\n\n")
                elif compared:
                    fh.write(f"{len(part.events)} event(s) received at or after {cut}, or with "
                             "no usable time (the operator workload"
                             + (f"; {untimed} with no usable requestReceivedTimestamp: missing, "
                                "null, or not an RFC 3339 time with a zone" if untimed else "")
                             + "). Only a rule over its corpus budget is flagged and warned "
                             "(shadow: never enforced).\n\n")
                fh.write("| rule | hits | per 10k | corpus budget |"
                         + (" status |" if compared else "") + " top actors |\n"
                         + "|---|---:|---:|---:|" + ("---|" if compared else "") + "---|\n")
                for key, sc, cap, over in prows:
                    actors = "; ".join(f"`{a}` x{n}" for a, n in list(sc["actors"].items())[:3])
                    status = (" **OVER corpus budget** |" if over else " ok |") if compared else ""
                    fh.write(f"| `{key}` | {sc['hits']} | {sc['rate_per_10k']} | {cap} |"
                             f"{status} {actors} |\n")
            fh.write("\n")

    status = 0
    if args.update:
        if args.rules:
            print("ERROR: --update scores every rule; do not pass rule paths.")
            return 1
        with open(SNAPSHOT, "w", encoding="utf-8") as fh:
            json.dump(snap, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print(f"\nWrote {os.path.relpath(SNAPSHOT, REPO)}.")
    elif args.check:
        if args.rules:
            print("ERROR: --check compares every rule; do not pass rule paths.")
            return 1
        try:
            with open(SNAPSHOT, encoding="utf-8") as fh:
                old = json.load(fh)
        except (OSError, json.JSONDecodeError):
            old = {}
        changes = diff_snapshots(old, snap)
        if changes:
            print("\nSTALE: detections/benign/scores.json does not match the current rules "
                  "and corpus:")
            print("\n".join(changes))
            print("Run `python3 detections/score_benign.py --update` and commit the result, so "
                  "the false-positive change is visible in review.")
            status = 1
        else:
            print("\nscores.json is current.")
    if (args.check or args.enforce) and unexempt:
        print(f"\nFAILED: {len(unexempt)} rule(s) are not scored (no benign slice reads their "
              "logsource) and no proof sidecar exempts them: " + ", ".join(unexempt))
        print("Leaving the false-positive layer is a human decision: add a slice for the "
              "logsource, or give the rule a `budget` with `unscored: <the reason>` in its proof "
              "sidecar (a protected path that needs a human approval).")
        status = 1
    if (args.check or args.enforce) and stale_exempt:
        print("\nFAILED: an `unscored` budget exempts rule(s) that are scored now; remove "
              "the stale exemption: " + ", ".join(stale_exempt))
        status = 1
    if args.enforce and over_enforce:
        print(f"\nFAILED: {len(over_enforce)} enforce-mode rule(s) over their benign budget: "
              + ", ".join(r["key"] for r, *_ in over_enforce))
        status = 1
    elif over_shadow or over_enforce:
        print(f"\n{len(over_shadow)} shadow-mode rule(s) over budget (warning only)"
              + (f"; {len(over_enforce)} enforce-mode (not enforced without --enforce)"
                 if over_enforce else "") + ".")
    if base is not None:
        rises = baseline_rises(base, scores)
        new = sorted(set(scores) - set(base["rules"]))
        print(f"\nBenign ratchet against {args.baseline_scores} (the base branch's snapshot):")
        if base.get("corpus_digest") != benign_corpus.corpus_digest(slices):
            print("  note: the corpus differs from the base's, so a rise may come from the "
                  "corpus, not the rule")
        for key, old, sc in rises:
            b = budget_for(key, default, budgets)
            grown = grown_actors(old, sc)
            print(f"  RISE {key}: hits {old['hits']} -> {sc['hits']} (budget "
                  f"{b.get('max_hits', 0)}); new or grown actors: "
                  + (", ".join(grown) or "none in the top actors"))
            annotate("error", f"{key} raises {sc['hits']} benign hit(s), {old['hits']} on the "
                     "base branch")
        if new:
            print(f"  {len(new)} rule(s) not in the base snapshot, governed by their budget "
                  "alone: " + ", ".join(new))
        if rises:
            print(f"\nFAILED: {len(rises)} rule(s) raise more benign hits than on the base "
                  "branch: " + ", ".join(k for k, *_ in rises))
            print("A rise inside a rule's budget still changes how noisy it is, so a human "
                  "decides: approve and merge by hand, or fix the rule. Fewer hits pass.")
            status = 1
        else:
            print(f"\nOK: no rule raises more benign hits than on the base branch "
                  f"({len(set(scores) & set(base['rules']))} rule(s) compared).")
    return status


if __name__ == "__main__":
    sys.exit(main())
