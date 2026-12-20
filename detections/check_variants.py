#!/usr/bin/env python3
"""
The representation gate: every rule must give the same hits when the same records
are stored, or matched, in another way.

Every validator and gate runs a rule in one way: pySigma's SQLite backend on the
table that sigma_eval.flatten() builds. That fixes four things that a real store
or backend decides in its own way (detections/SEMANTICS.md): the JSON text of a
list, a list as one value, the letter case of LIKE, and the regex dialect. A rule
that holds only for the one way of the oracle passes every other gate.

This gate runs each rule again on the same records, once for each VARIANT, and
compares the hits with the default run:

  compact  event transformation. A list is JSON text without blanks
           (`[{"a":1,"b":2}]`), key order kept: sigma_eval.flatten(separators=(",", ":")).
           The default text has a blank after each `,` and `:`.
  sorted   event transformation. As compact, and the keys of each object are sorted
           (a store that does not keep the key order of an object).
  multi    separate matcher. A list is not text: the field has one value for each
           element (a scalar as it is, an object or a list as its default JSON
           text), and an item holds when it holds on one value. So two items on
           one list can hold on two different elements, and `not item` holds when
           no value matches. An empty list has no value. Each item runs alone with
           the real backend on each value, and the rule's own condition composes
           the results (as check_null_safety.py composes them). It does not cover
           a correlation rule on records with a list, or an item that negates
           inside itself (`|neq`) on a list, and it fails such a rule. A
           store that explodes a list into leaf fields or indexed keys is not this
           model: check_provider_mappings.py prints that mode as a warning for the
           Kubernetes audit rules.
  cs_like  oracle option. LIKE does not fold letter case, so |contains,
           |startswith, |endswith and a wildcard value are case-sensitive:
           sigma_eval.EventTable(case_sensitive_like=True).
  re2      separate matcher for `|re`. RE2's search in place of Python's re.search:
           sigma_eval.EventTable(regexp=...). It needs the module re2 (google-re2).
           Without the module the variant does NOT run, and the report says so;
           --require-re2 (as CI passes it) makes that an error.

The records are every case of the rule's sidecar and, for a cloud rule, the attack
and benign fixtures of its rows in validate_cloud_detections.MANIFEST (the event
sets of check_null_safety.py), each from its raw records, not from flattened ones.

A DIFFERENCE is an event set whose hits (the records that fire; for a correlation,
the alerts) are not the hits of the default run. Its fault is one of three values:

  loss  a record that fires by default does not fire. On a positive case or an
        attack fixture the rule misses the technique on that representation.
  gain  a record that is quiet by default fires. On a near-miss the item that the
        case breaks does not hold it; on a filtered case the filter does not
        apply; on a confounder, a benign case or a benign fixture it is a false
        positive. A positive case or an attack fixture can gain a hit too (a
        record of the set that is quiet by default).
  loss+gain  an event set that loses one hit and gains another. The two meanings
        above hold together.

A change of the verdict of the set (fires / quiet) and a change of hits inside a
set that still fires both count. Each difference names the items whose truth
changed on the records in question, and the value they read.

A negative case that stays quiet can still stop being a proof: a near-miss or a
filtered case declares the item that it breaks (`breaks`), and under a variant
another item can keep it quiet. Such a case is reported as WEAKENED (a note, and
in --json); it does not fail the run. The note is made for a plain rule under
`compact`, `sorted`, `cs_like` and `re2`. It is not made under `multi`, and not
for a correlation rule: a negative case that is weakened there is not reported.

EXPECTED DIFFERENCES. The proof sidecar of a rule
(detections/proof/<technique>/<stem>.proof.yml, the format of detproof) lists each
known difference of the rule under `expected_differences`. Together they are the
expected list. An entry holds the variant, the event set (`source: case` and the
name of the case, or `source: evidence` and the path of the fixture), the fault, the hits that are
lost and gained (each hit is the list of its record numbers in the event set), the
items whose truth changes, a reason, one sentence that says why the difference is
accepted (`why`) and, where one exists, the entry of detections/RULE_DEFECTS.md
that tracks it (`defect`), and its `owner`: the person or team that accepted the
difference. The reason names the cause of the variant (REASONS), and a reason
of another variant is refused. The gate proves one thing about a reason: KEY_ORDER
on an event set that differs as `compact` text too is refused. The `why` is what a
person judges; the gate does not judge its words. An entry is a human approval,
like a waiver of check_sufficiency.py:
propose it in the pull request (--propose prints the list that this run shows).
The run fails on
  - a difference that is not listed (new);
  - a listed difference whose fault, hits or items changed;
  - a listed entry that shows no difference (stale): delete it;
  - a reason that is not one of REASONS for that variant, or a KEY_ORDER entry
    whose event set differs as `compact` text too;
  - an entry without an `owner` (or with one that starts with TODO);
  - an entry without a `why`: empty, or starting with TODO (the text that
    --propose writes), also after white space; or a second entry for one event
    set and variant;
  - a `defect` that is not an open entry of RULE_DEFECTS.md that names the rule;
  - an entry of a variant that did not run, with --require-re2.
--baseline-expected DIR only compares the list with the list of the base branch
(DIR: detections/proof of a checkout of the base; data; no rule runs): an entry
that the base does not hold, or that differs from it, fails. The owner is not
compared. So without a human decision the list can only shrink. A base tree that
still holds detections/variants/expected.json (the registry before the sidecars)
is read from that file. A base tree without sidecars and without that file gives
a notice and exit 0; a path with no base tree is an error.
The sufficiency-ratchet job runs it on a pull request. The code that reads the
list is the code of the head, so the comparison binds the list, not the gate
(docs/ROADMAP.md, item R8).

SAME INPUT. A variant that gives a rule the same input as an earlier run of the
same event set is not run again: its answer is the answer of that run. That holds
for `compact` and `sorted` when no record changes (no list), for `sorted` when its
records are those of `compact`, for `multi` when no record holds a list, for
`cs_like` when no query of the rule holds LIKE, and for `re2` when none holds
REGEXP. The self-test proves on the golden probes that this changes no answer.

IN FORCE. Before a rule runs, each variant must be in force: each golden probe
that names the variant gives the answer that PROBES declares for it, and one of
these answers is not the default answer. A variant that changes nothing passes
every rule, and a variant that changes less than declared (`sorted` without its
key sort is `compact`) passes rules that it must fail. Then the gate stops with
exit code 2 and names that variant.

THE DOCUMENT. detections/SEMANTICS.md says what the oracle decides, and proves each
statement with a golden probe (the table PROBES below: one detection, one record,
and the answer by default and under each variant). The self-test proves each
answer. The document holds the table of --probes between two marker lines, and
its text names a probe by its id. --check-doc fails when the table of the
document is not the table of this run (stale), when the text names a probe that
PROBES does not hold, and when a probe has no name in the text. --write-doc
writes the table. No rule runs in these two modes.

Usage:
    python3 detections/check_variants.py                    # every rule (the gate)
    python3 detections/check_variants.py detections/sigma/T1537/aws_snapshot_or_ami_made_public.yml
    python3 detections/check_variants.py --require-re2      # as CI runs it
    python3 detections/check_variants.py --json out.json --markdown "$GITHUB_STEP_SUMMARY"
    python3 detections/check_variants.py --propose          # the entries of this run, for the sidecars
    python3 detections/check_variants.py --baseline-expected BASE/detections/proof
    python3 detections/check_variants.py --probes           # the golden probes as a table
    python3 detections/check_variants.py --check-doc        # the probe table of SEMANTICS.md is current
    python3 detections/check_variants.py --write-doc        # write that table
    python3 detections/check_variants.py --self-test        # probes and constructed rules

Exit 0 when no rule has a new difference and the expected list holds, 1 when a
rule fails, the list does not hold or the document does not agree with the probes,
2 when a variant is not in force (also --require-re2 without the module) or
--baseline-expected names no base tree.
"""

import os
import sys

# Running this script puts detections/ first on sys.path. Import the standard
# library before it is there (as check_null_safety.py does).
_HERE = os.path.dirname(os.path.abspath(__file__))
if sys.path and os.path.abspath(sys.path[0] or os.curdir) == _HERE:
    del sys.path[0]

import argparse  # noqa: E402
import glob  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402

import yaml  # noqa: E402

sys.path.insert(0, _HERE)
import sigma_eval  # noqa: E402  (checks detections/ before pySigma loads)
import sigma_explain  # noqa: E402
import rule_cases  # noqa: E402

REPO = os.path.dirname(_HERE)
SIGMA = os.path.join(REPO, "detections", "sigma")
PROOF = os.path.join(REPO, "detections", "proof")
EXPECTED = PROOF        # the expected list: `expected_differences` of each proof sidecar
# A base tree from before the sidecars holds the list in this file.
LEGACY_EXPECTED = os.path.join("variants", "expected.json")
# How a sidecar names a cloud fixture (from the root of the repository).
FIXTURES = "detections/cloud/fixtures/"
SEMANTICS = os.path.join(REPO, "detections", "SEMANTICS.md")
DEFECTS = os.path.join(REPO, "detections", "RULE_DEFECTS.md")

VARIANTS = ("compact", "sorted", "multi", "cs_like", "re2")
HOW = {
    "compact": "event transformation: a list as JSON text without blanks",
    "sorted": "event transformation: a list as JSON text without blanks, keys sorted",
    "multi": "separate matcher: a list as one value for each element",
    "cs_like": "oracle option: LIKE does not fold letter case",
    "re2": "separate matcher for |re: RE2",
}


# ---- the RE2 matcher ---------------------------------------------------------


def re2_search():
    """search(pattern, text) with RE2, or (None, reason) when the module is missing."""
    try:
        import re2  # google-re2
    except ImportError:
        return None, "the module re2 (google-re2) is not installed"
    if not hasattr(re2, "Options"):
        return None, "the module re2 is not google-re2 (it has no Options)"
    compiled = {}

    def search(pattern, text):
        rx = compiled.get(pattern)
        if rx is None:
            options = re2.Options()
            options.log_errors = False
            # The backend writes |i, |m and |s as a (?i), (?m), (?s) prefix, which
            # RE2 reads itself.
            rx = compiled[pattern] = re2.compile(pattern, options)
        return rx.search(text) is not None

    return search, None


# ---- the multi-valued list model --------------------------------------------


def _scalar(value):
    return value if value is None or isinstance(value, (str, int, float)) else json.dumps(value)


def split_lists(obj, prefix=""):
    """One raw record -> (scalars, lists): the flat scalar fields, and for each list
    field the values of its elements (a scalar as it is, an object or a list as its
    default JSON text). An object recurses, as in sigma_eval.flatten()."""
    scalars, lists = {}, {}
    for key, val in obj.items():
        name = f"{prefix}{key}"
        if isinstance(val, dict):
            inner_scalars, inner_lists = split_lists(val, f"{name}.")
            scalars.update(inner_scalars)
            lists.update(inner_lists)
        elif isinstance(val, list):
            lists[name] = [_scalar(v) for v in val]
        else:
            scalars[name] = val
    return scalars, lists


def multi_truth(rule, raw_events):
    """Per record: {atom: bool} in the multi-valued model, for a plain rule.

    One table holds, for each record, a base row (its scalar fields; a list field is
    absent) and one row for each element of each list field (the scalar fields and
    that one value). An item on a list field holds when it holds on one of that
    field's rows; any other item is read on the base row."""
    rows, base, element = [], [], []
    for raw in raw_events:
        scalars, lists = split_lists(raw)
        base.append(len(rows))
        rows.append(scalars)
        ids = {}
        for name, values in lists.items():
            ids[name.lower()] = list(range(len(rows), len(rows) + len(values)))
            rows += [dict(scalars, **{name: v}) for v in values]
        element.append(ids)
    try:
        table = sigma_eval.EventTable(rows)
    except sigma_eval.EventError as e:
        # A row of this table is a record or one element of a list of a record: name
        # the record.
        record = max(i for i, first in enumerate(base) if first <= e.index)
        raise sigma_eval.EventError(record, len(raw_events), e.keys, (
            e.problem + (" (a value of an element of a list, as the multi-valued model "
                         "holds it)" if e.index != base[record] else ""))) from None
    out = [dict() for _ in raw_events]
    list_fields = {name for ids in element for name in ids}
    for atom in rule.items:
        field = (rule.item_field[atom] or "").lower()
        if field in list_fields and rule.item_negates(atom):
            raise ValueError(f"item {atom} negates inside itself (`|neq`) on a list: the "
                             "multi-valued model does not say if one value or every value "
                             "must differ")
        holds = {i for hit in table.hit_indices(rule.item_sql(atom)) for i in hit}
        for i in range(len(raw_events)):
            ids = element[i].get(field)
            out[i][atom] = any(r in holds for r in ids) if ids else base[i] in holds
    return out


def has_list(obj):
    if isinstance(obj, list):
        return True
    return isinstance(obj, dict) and any(has_list(v) for v in obj.values())


# ---- one event set under one variant -----------------------------------------


def _canon(hits):
    return sorted(sorted(h) for h in hits)


def sql_words(rule, sql):
    """Which of the operators that a variant changes (`like`, `regexp`) the queries
    of the rule hold: the compiled rule and each item alone (a correlation: also
    each base). A query without the operator gives the same answer under the
    variant. The search ignores letter case and also finds the word inside a value
    (then the variant runs, which is the safe side)."""
    parts = list(rule.bases.values()) if rule.is_correlation else [rule]
    texts = [sql] + [q for part in parts for q in (part.sql, *part.items.values())]
    return {word for word in ("like", "regexp")
            if any(re.search(rf"(?i)\b{word}\b", text) for text in texts)}


class Context:
    """The matchers of this run: the records of the default run, which variants
    run, and why one does not.

    shortcuts=False runs each variant on its own table, also where its input is
    the input of an earlier run (see SAME INPUT in the module text). Only the
    self-test uses it, to prove that the shortcuts change no answer."""

    WORD = {"cs_like": "like", "re2": "regexp"}

    def __init__(self, variants=VARIANTS, shortcuts=True):
        self.search, self.re2_missing = re2_search()
        self.variants = [v for v in variants if v != "re2" or self.search]
        self.skipped = {"re2": self.re2_missing} if "re2" in variants and not self.search else {}
        self.shortcuts = shortcuts

    @staticmethod
    def default_records(raw_events):
        """The flattened records of the default run: sigma_eval.flatten() with its
        defaults, as each validator and gate reads a record. (The self-test
        replaces it to prove the in-force check.)"""
        return [sigma_eval.flatten(e) for e in raw_events]

    @staticmethod
    def records(variant, raw_events):
        """The flattened records of an event transformation (`compact`, `sorted`)."""
        if variant == "compact":
            return [sigma_eval.flatten(e, separators=(",", ":")) for e in raw_events]
        if variant == "sorted":
            return [sigma_eval.flatten(e, separators=(",", ":"), sort_keys=True)
                    for e in raw_events]
        raise ValueError(variant)

    def table(self, variant, flat):
        """The EventTable of a record or table variant (not `multi`). flat: the
        records of the variant for `compact` and `sorted`, else the default ones."""
        if variant in ("compact", "sorted"):
            return sigma_eval.EventTable(flat)
        if variant == "cs_like":
            return sigma_eval.EventTable(flat, case_sensitive_like=True)
        if variant == "re2":
            return sigma_eval.EventTable(flat, regexp=self.search)
        raise ValueError(variant)


class Run:
    """One rule on one event set: the default hits, and the hits of each variant."""

    def __init__(self, rule, sql, raw_events, ctx, words=None):
        self.rule, self.sql, self.raw, self.ctx = rule, sql, raw_events, ctx
        self.flat = ctx.default_records(raw_events)
        self.table = sigma_eval.EventTable(self.flat)
        self.hits = _canon(self.table.hit_indices(sql))
        self.lists = any(has_list(e) for e in raw_events)
        self.words = sql_words(rule, sql) if words is None else words
        self._records = {}  # compact, sorted -> the flattened records
        self._input = {}    # variant -> the run that has the same input (None: default)
        self._tables = {}   # input -> EventTable
        self._hits = {}     # input -> hits
        self._truth = {}    # input -> per record {atom: bool}
        self._flips = {}    # input -> (grade, single flips) of the closest record

    def records(self, variant):
        if variant not in self._records:
            self._records[variant] = self.ctx.records(variant, self.raw)
        return self._records[variant]

    def input_of(self, variant):
        """The run whose input the variant has: None (the default run), an earlier
        variant, or the variant itself (its input is new). See SAME INPUT."""
        if variant is None or not self.ctx.shortcuts:
            return variant
        if variant not in self._input:
            same = variant
            if variant in ("compact", "sorted"):
                if self.records(variant) == self.flat:
                    same = None
                elif variant == "sorted" and self.records("sorted") == self.records("compact"):
                    same = "compact"
            elif variant == "multi":
                same = variant if self.lists else None
            elif self.ctx.WORD[variant] not in self.words:
                same = None
            self._input[variant] = same
        return self._input[variant]

    def variant_table(self, variant):
        key = self.input_of(variant)
        if key is None:
            return self.table
        if key not in self._tables:
            flat = self.records(key) if key in ("compact", "sorted") else self.flat
            self._tables[key] = self.ctx.table(key, flat)
        return self._tables[key]

    def truth(self, variant=None):
        """Per record {atom: bool}; a correlation: {"<base>/<atom>": bool} of its bases."""
        key = self.input_of(variant)
        if key not in self._truth:
            parts = self.rule.bases.items() if self.rule.is_correlation else [(None, self.rule)]
            rows = [dict() for _ in self.raw]
            for ref, part in parts:
                if key == "multi":
                    found = multi_truth(part, self.raw)
                else:
                    found, _ = part.truth_table(self.variant_table(key))
                for i, row in enumerate(found):
                    rows[i].update({(f"{ref}/{a}" if ref else a): v for a, v in row.items()})
            self._truth[key] = rows
        return self._truth[key]

    def variant_hits(self, variant):
        key = self.input_of(variant)
        if key is None:
            return self.hits                # the same input: the same hits
        if key not in self._hits:
            if key == "multi":
                if self.rule.is_correlation:
                    if self.lists:
                        raise ValueError("the multi-valued model does not cover a "
                                         "correlation rule on records with a list")
                    return self.hits        # no list in any record: the same records
                composed = [[i] for i, row in enumerate(self.truth()) if self.rule.evaluate(row)]
                if composed != self.hits:
                    raise ValueError("internal error: the items' default values, composed "
                                     f"through the condition, give hits {composed}; the "
                                     f"compiled rule gives {self.hits} (report it)")
                self._hits[key] = [[i] for i, row in enumerate(self.truth("multi"))
                                   if self.rule.evaluate(row)]
            else:
                self._hits[key] = _canon(self.variant_table(key).hit_indices(self.sql))
        return self._hits[key]

    def changed_items(self, variant, records):
        """[(record, atom, default truth, variant truth)] on the given records."""
        before, after = self.truth(), self.truth(variant)
        return [(i, atom, before[i][atom], after[i][atom])
                for i in records for atom in before[i] if before[i][atom] != after[i][atom]]

    def _item(self, atom):
        if self.rule.is_correlation:
            ref, _, name = atom.partition("/")
            return self.rule.bases[ref], name
        return self.rule, atom

    def item_field(self, atom):
        rule, name = self._item(atom)
        return rule.item_field[name]

    def item_test(self, atom):
        """How the backend tests the item: "like", "regexp" or "other"."""
        rule, name = self._item(atom)
        sql = rule.item_sql(name)
        return "regexp" if " REGEXP " in sql else "like" if " LIKE " in sql else "other"

    def reads_list(self, record, field):
        """Is the field a list in the raw record (not text that looks like one)?"""
        lists = split_lists(self.raw[record])[1]
        return (field or "").lower() in {name.lower() for name in lists}

    def value(self, record, field):
        """What the default run reads in the field (field names: any letter case)."""
        flat = self.flat[record]
        if field in flat:
            return flat[field]
        return next((v for k, v in flat.items() if k.lower() == (field or "").lower()), None)

    def _flips_of(self, key):
        """(grade, single flips) of the closest record, as rule_cases.py grades a
        negative case, on the table of one input (None: the default)."""
        if key not in self._flips:
            table = self.variant_table(key)
            verdicts = sigma_explain.judge_events(self.rule.stripped(), table.events, table)
            best = min(verdicts, key=lambda v: (sigma_explain.KIND_RANK[v.kind], -v.closeness))
            self._flips[key] = (best.kind, set(best.atoms))
        return self._flips[key]

    def weakened(self, variant, case):
        """A near-miss or a filtered case that stays quiet under the variant, while an
        item that it declares (`breaks`) is no longer a single flip that fires the
        rule there. Plain rules, record and table variants only. Returns the text, or
        None."""
        if (self.rule.is_correlation or variant == "multi" or self.hits
                or case.get("kind") not in ("near-miss", "filtered")):
            return None
        key = self.input_of(variant)
        if key is None:
            return None                     # the same input: the same grade
        breaks = case.get("breaks") or []
        declared = breaks if isinstance(breaks, list) else [breaks]
        kind0, atoms0 = self._flips_of(None)
        if kind0 not in sigma_explain.NON_TRIVIAL or not set(declared) <= atoms0:
            return None                     # rule_cases.py fails this case by default
        kind, atoms = self._flips_of(key)
        if kind in sigma_explain.NON_TRIVIAL and set(declared) <= atoms:
            return None
        return (f"quiet in both, but `breaks` {declared} is no longer one flip from a hit "
                f"(graded {kind}; single flips: {', '.join(sorted(atoms)) or 'none'})")


# ---- differences -------------------------------------------------------------


class Difference:
    def __init__(self, variant, rule, platform, source, name, kind, run, hits):
        self.variant, self.rule, self.platform = variant, rule, platform
        self.source, self.name, self.kind = source, name, kind
        self.default_hits, self.variant_hits = len(run.hits), len(hits)
        self.lost = [h for h in run.hits if h not in hits]
        self.gained = [h for h in hits if h not in run.hits]
        self.fault = "loss+gain" if self.lost and self.gained else "loss" if self.lost else "gain"
        records = sorted({i for h in self.lost + self.gained for i in h})
        self.changes = []
        try:
            for i, atom, before, after in run.changed_items(variant, records):
                field = run.item_field(atom)
                self.changes.append({"record": i, "item": atom, "default": before,
                                     "variant": after, "field": field,
                                     "test": run.item_test(atom),
                                     "list": run.reads_list(i, field),
                                     "value": sigma_explain._short(run.value(i, field), 160)})
        except Exception as e:  # noqa: BLE001 - the explanation must not hide the difference
            self.changes.append({"record": -1, "item": f"(cannot explain: {e})", "default": None,
                                 "variant": None, "field": None, "value": ""})
        self.items = sorted({c["item"] for c in self.changes})
        self.status, self.entry, self.note = "new", None, ""

    @property
    def key(self):
        return (self.variant, self.rule, self.source, self.name)

    def text(self):
        if self.default_hits and not self.variant_hits:
            verdict = f"fires by default, quiet as {self.variant}"
        elif self.variant_hits and not self.default_hits:
            verdict = f"quiet by default, fires as {self.variant}"
        else:
            verdict = (f"fires in both, but the hits differ as {self.variant} "
                       f"({self.default_hits} -> {self.variant_hits})")
        # A set that loses one hit and gains another (loss+gain) gets both meanings.
        positive = self.kind in ("positive", "attack")
        meaning = []
        if self.lost:
            meaning.append("the rule misses the technique on that representation"
                           if positive else "a hit is lost")
        if self.gained:
            meaning.append("a record that is quiet by default fires there" if positive
                           else "the item that the case breaks does not hold it there"
                           if self.kind == "near-miss"
                           else "the filter does not apply there" if self.kind == "filtered"
                           else "a false positive there")
        return f"[{self.variant}] {self.fault}: {verdict}; {', and '.join(meaning)}"

    def lines(self):
        out = []
        for c in self.changes:
            if c["record"] < 0:
                out.append(c["item"])
                continue
            out.append(f"record #{c['record']}: {c['item']}: "
                       f"{'yes' if c['default'] else 'no'} -> {'yes' if c['variant'] else 'no'}"
                       f"; {c['field']} = {c['value']}")
        return out

    def as_dict(self):
        return {"variant": self.variant, "rule": self.rule, "platform": self.platform,
                "source": self.source, "name": self.name, "kind": self.kind,
                "fault": self.fault, "default_hits": self.default_hits,
                "variant_hits": self.variant_hits, "lost": self.lost, "gained": self.gained,
                "items": self.items, "changes": self.changes, "status": self.status,
                "reason": (self.entry or {}).get("reason"),
                "defect": (self.entry or {}).get("defect"), "note": self.note}

    def proposal(self):
        return {"variant": self.variant, "rule": self.rule, "source": self.source,
                "name": self.name, "fault": self.fault, "lost": self.lost,
                "gained": self.gained, "items": self.items,
                "reason": (self.entry or {}).get("reason", "TODO"),
                **({"defect": self.entry["defect"]} if (self.entry or {}).get("defect") else {}),
                "why": (self.entry or {}).get("why", "TODO: one line, what the rule relies on")}


class Problem:
    """A row that fails the run and is not a difference (a rule that cannot be
    checked, a bad entry of the expected list). of_list: a problem of the expected
    list itself (it cannot be read, an entry has a bad form, a second entry); it
    names no rule, and its `rule` is "-"."""

    def __init__(self, rule, detail, of_list=False):
        self.rule, self.detail, self.of_list = rule, detail, of_list


# ---- one rule ----------------------------------------------------------------


def cloud_fixtures():
    """{abs rule path: [(source, name, kind, raw records, None)]} from the cloud MANIFEST.

    A fixture is read as the cloud validator reads it (load_fixture()), and its raw
    records are given to the variants. For a fixture that the loader cannot read (its
    FixtureError), the entry holds the error in place of the records, and check_rule()
    fails the rule with a line that names the fixture."""
    import validate_cloud_detections as cloud
    out = {}
    for _trr, folder, fname, attack, benign, *_ in cloud.MANIFEST:
        path = os.path.abspath(os.path.join(cloud.SIGMA, folder, fname))
        for kind, rel in (("attack", attack), ("benign", benign)):
            fixture = os.path.join(cloud.FIX, rel)
            try:
                cloud.load_fixture(fixture)
                records = cloud.load_records(fixture)
            except cloud.FixtureError as e:
                records = e
            out.setdefault(path, []).append(("fixture", rel, kind, records, None))
    return out


def event_sets(rule_path, fixtures):
    """([(source, name, kind, raw events, case or None)], errors): sidecar cases, then
    fixtures. An error is the text of a problem row: a sidecar error, or a fixture that
    the loader cannot read."""
    sets, errors = [], []
    path = rule_cases.cases_path(rule_path)
    if os.path.exists(path):
        cases, errors = rule_cases.load_cases(path)
        errors = [f"sidecar error: {e}" for e in errors]
        sets += [("case", c["name"], c["kind"], c["events"], c) for c in cases]
    for entry in fixtures.get(os.path.abspath(rule_path), []):
        if isinstance(entry[3], Exception):
            errors.append(f"the loader of the cloud validator cannot read the {entry[2]} "
                          f"fixture: {entry[3]}")
        else:
            sets.append(entry)
    return sets, errors


def platform_of(rule):
    source = rule.logsource or {}
    return str(source.get("product") or source.get("category") or "unknown")


def check_rule(rule_path, fixtures, ctx, rule=None, sets=None):
    """(rel, sets checked, differences, problems, weakened notes) for one rule."""
    rel = os.path.relpath(rule_path, SIGMA)
    rule = rule or sigma_explain.load(rule_path)
    sql = rule.sql if sets is not None else sigma_eval.compile_rule(rule_path)
    errors = []
    if sets is None:
        sets, errors = event_sets(rule_path, fixtures)
    problems = [Problem(rel, e) for e in errors]
    if not sets and not errors:
        problems.append(Problem(rel, "no sidecar case and no cloud fixture: nothing shows "
                                     "what the rule does under a variant"))
    differences, weakened = [], []
    words = sql_words(rule, sql)
    for source, name, kind, raw, case in sets:
        run = Run(rule, sql, raw, ctx, words)
        for variant in ctx.variants:
            try:
                hits = run.variant_hits(variant)
            except Exception as e:  # noqa: BLE001 - one variant must not hide the others
                problems.append(Problem(rel, f"{source} {kind} {name}: [{variant}] cannot "
                                             f"check: {type(e).__name__}: {e}"))
                continue
            if hits != run.hits:
                differences.append(Difference(variant, rel, platform_of(rule), source, name,
                                              kind, run, hits))
            elif case is not None:
                why = run.weakened(variant, case)
                if why:
                    weakened.append({"variant": variant, "rule": rel, "source": source,
                                     "name": name, "kind": kind, "detail": why})
    return rel, len(sets), differences, problems, weakened


# ---- the expected list -------------------------------------------------------

# Each reason names the cause of one variant: what that variant changes for an
# item. A new reason is a change to this script, which a human reviews.
# What _proof() proves for an entry:
#   KEY_ORDER  the event set does not differ as `compact` text (the same text
#              without blanks, in the key order of the record). This check can fail.
#              Its second half (each changed item reads a list) holds for every
#              difference of `sorted`.
#   LIKE_CASE, LIST_TEXT  each changed item is a LIKE test, or reads a field that is
#              a list. That holds for every difference of `cs_like` and of `multi`:
#              the variant changes nothing else. So these two checks cannot fail on
#              a real run. They do not say why the rule needs the letter case or the
#              text of the list: the `why` of the entry says that, and a person
#              judges it.
REASONS = {
    "KEY_ORDER": ("sorted", "the item reads a field that is a list, as JSON text; the "
                            "difference shows with sorted keys and not in the compact "
                            "text, so the item needs the key order of the record"),
    "LIKE_CASE": ("cs_like", "the item is a LIKE test (|contains, |startswith, |endswith or a "
                             "wildcard value); a LIKE that does not fold letter case gives "
                             "another answer"),
    "LIST_TEXT": ("multi", "the item reads a field that is a list; a multi-valued field "
                           "gives the item one element at a time"),
}
ENTRY_KEYS = {"variant", "rule", "source", "name", "fault", "lost", "gained", "items",
              "reason", "why"}
_TEXT_KEYS = ("variant", "rule", "source", "name", "fault", "reason", "why")


def _is_hits(value):
    """A list of hits; each hit is a list of record numbers."""
    return isinstance(value, list) and all(
        isinstance(hit, list) and hit and all(type(i) is int for i in hit) for hit in value)


def _entry_fault(entry):
    """What is wrong with the form of one entry, or None."""
    if not isinstance(entry, dict) or not ENTRY_KEYS <= set(entry) \
            or set(entry) - ENTRY_KEYS - {"defect"}:
        return f"want the keys {sorted(ENTRY_KEYS)} and, optionally, defect"
    for key in _TEXT_KEYS + (("defect",) if "defect" in entry else ()):
        if not isinstance(entry[key], str):
            return f"`{key}` must be text"
    if not isinstance(entry["items"], list) or not all(isinstance(i, str) for i in entry["items"]):
        return "`items` must be a list of item names"
    if not _is_hits(entry["lost"]) or not _is_hits(entry["gained"]):
        return "`lost` and `gained` must be lists of hits (a hit: a list of record numbers)"
    return None


def _sidecar_entries(root):
    """([(where, entry)], errors) from `expected_differences` of each proof sidecar
    under `root`, in the form of the list: with the rule, the source `fixture` and
    the name of the fixture from detections/cloud/fixtures. The owner is checked
    here and is not a part of the entry (the ratchet does not compare it)."""
    raw, errors = [], []
    for path in sorted(glob.glob(os.path.join(root, "*", "*.proof.yml"))):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        shown = os.path.relpath(path, REPO)
        try:
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
            errors.append(f"{shown}: cannot read: {type(e).__name__}")
            continue
        if doc is None:
            continue
        if not isinstance(doc, dict):
            errors.append(f"{shown}: the sidecar is not a mapping")
            continue
        if "expected_differences" not in doc:
            continue
        if not isinstance(doc["expected_differences"], list):
            errors.append(f"{shown}: `expected_differences` must be a list")
            continue
        for n, item in enumerate(doc["expected_differences"]):
            where = f"{shown} expected difference {n}"
            if not isinstance(item, dict) or "rule" in item:
                errors.append(f"{where}: want the keys {sorted(ENTRY_KEYS - {'rule'})}, owner "
                              "and, optionally, defect")
                continue
            entry = dict(item)
            owner = entry.pop("owner", None)
            if not isinstance(owner, str) or not owner.strip():
                errors.append(f"{where}: no `owner` (the person or team that accepted the "
                              "difference)")
                continue
            if owner.lstrip().startswith("TODO"):
                errors.append(f"{where}: `owner` starts with TODO (the text that --propose "
                              "writes)")
                continue
            entry["rule"] = rel[:-len(".proof.yml")] + ".yml"
            if entry.get("source") == "evidence":
                entry["source"] = "fixture"
                if isinstance(entry.get("name"), str) and entry["name"].startswith(FIXTURES):
                    entry["name"] = entry["name"][len(FIXTURES):]
            raw.append((where, entry))
    return raw, errors


def load_expected(path):
    """(entries, errors). `path`: a folder of proof sidecars (detections/proof), or
    the JSON file of a tree from before the sidecars. A path that is not there is
    an empty list."""
    if not os.path.exists(path):
        return [], []
    if os.path.isdir(path):
        raw, errors = _sidecar_entries(path)
    else:
        try:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError) as e:
            return [], [f"{path}: cannot read: {e}"]
        if not isinstance(doc, dict) or doc.get("schema") != 1 \
                or not isinstance(doc.get("expected"), list):
            return [], [f"{path}: want {{\"schema\": 1, \"expected\": [...]}}"]
        raw, errors = [(f"{os.path.relpath(path, REPO)} entry {n}", entry)
                       for n, entry in enumerate(doc["expected"])], []
    entries, seen = [], set()
    for where, entry in raw:
        fault = _entry_fault(entry)
        if fault:
            errors.append(f"{where}: {fault}")
            continue
        key = (entry["variant"], entry["rule"], entry["source"], entry["name"])
        if key in seen:
            errors.append(f"{where}: a second entry for {key}")
            continue
        seen.add(key)
        entries.append(entry)
    return entries, errors


_ENTRY_ORDER = ("variant", "rule", "source", "name", "fault", "lost", "gained", "items",
                "reason", "defect", "why")


def sidecar_form(entry, owner):
    """An entry of the list as its proof sidecar holds it."""
    out = {k: entry[k] for k in _ENTRY_ORDER if k in entry and k != "rule"}
    if out["source"] != "case":
        out["source"], out["name"] = "evidence", FIXTURES + out["name"]
    out["owner"] = owner
    return out


def format_expected(entries):
    """The text of an expected list, for each rule as `expected_differences` of its
    proof sidecar. --propose prints it. The owner is for a person to name."""
    by_rule = {}
    for entry in entries:
        by_rule.setdefault(entry["rule"], []).append(
            sidecar_form(entry, "TODO: who accepted it"))
    parts = []
    for rule in sorted(by_rule):
        parts.append(f"# detections/proof/{rule[:-len('.yml')]}.proof.yml\n"
                     + yaml.safe_dump({"expected_differences": by_rule[rule]}, sort_keys=False,
                                      allow_unicode=True, width=100))
    return "\n".join(parts)


def open_defects(path=DEFECTS):
    """{ID: text of its section} for each ID of the Summary table of RULE_DEFECTS.md
    (the table that research/tools/coverage_report.py counts)."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return {}
    summary = text.split("\n## Summary", 1)[-1].split("\n## ", 1)[0]
    out = {}
    for ident in re.findall(r"(?m)^\|\s*\[?(\w+)\]?", summary):
        section = re.search(rf"(?ms)^### {re.escape(ident)}\. .*?(?=^### |^## |\Z)", text)
        if section:
            out[ident] = section.group(0)
    return out


def judge_expected(differences, entries, ctx, checked_rules, require_re2=False, defects=None,
                   every_rule=False):
    """Mark each listed difference as expected; return the problems of the list.

    checked_rules: the rules of this run (rel paths). An entry of a rule that this
    run did not check is left alone on a run of some rule files, and is stale on a
    run of every rule (every_rule): the rule is gone or has another name."""
    defects = open_defects() if defects is None else defects
    by_key = {d.key: d for d in differences}
    compact = {d.key[1:] for d in differences if d.variant == "compact"}
    problems = []
    for entry in entries:
        key = (entry["variant"], entry["rule"], entry["source"], entry["name"])
        label = f"expected [{entry['variant']}] {entry['source']} {entry['name']}"
        if entry["rule"] not in checked_rules:
            if every_rule:
                problems.append(Problem(entry["rule"], f"{label}: stale: no rule file "
                                        f"detections/sigma/{entry['rule']}; delete the entry"))
            continue
        if entry["variant"] in ctx.skipped:
            if require_re2:
                problems.append(Problem(entry["rule"], f"{label}: the variant did not run"))
            continue
        bad = None
        reason = REASONS.get(entry["reason"])
        diff = by_key.get(key)
        if diff is None:
            bad = "stale: this run shows no such difference; delete the entry"
        elif reason is None or reason[0] != entry["variant"]:
            bad = (f"reason {entry['reason']!r} is not a reason of the variant "
                   f"{entry['variant']} ({', '.join(k for k, v in REASONS.items() if v[0] == entry['variant']) or 'none'})")
        elif diff.fault != entry["fault"] or diff.items != sorted(entry["items"]):
            bad = (f"the difference changed: listed {entry['fault']} on {sorted(entry['items'])}, "
                   f"this run shows {diff.fault} on {diff.items}")
        elif diff.lost != _canon(entry["lost"]) or diff.gained != _canon(entry["gained"]):
            bad = (f"the hits changed: listed lost {_canon(entry['lost'])}, gained "
                   f"{_canon(entry['gained'])}; this run shows lost {diff.lost}, gained "
                   f"{diff.gained}")
        elif not str(entry["why"]).strip():
            bad = "`why` is empty"
        elif str(entry["why"]).lstrip().startswith("TODO"):
            bad = "`why` starts with TODO (the text that --propose writes)"
        else:
            bad = _proof(entry, diff, compact)
        if not bad and entry.get("defect") is not None:
            section = defects.get(entry["defect"])
            stem = os.path.basename(entry["rule"])[:-len(".yml")]
            if section is None:
                bad = (f"defect {entry['defect']!r} is not an open entry of "
                       "detections/RULE_DEFECTS.md (its Summary table)")
            elif stem not in section:
                bad = f"the entry {entry['defect']} of RULE_DEFECTS.md does not name {stem}"
        if bad:
            problems.append(Problem(entry["rule"], f"{label}: {bad}"))
            if diff is not None:
                diff.note = "listed, but the entry does not hold"
        else:
            diff.status, diff.entry = "expected", entry
    return problems


def _proof(entry, diff, compact):
    """None when the reason of an entry holds on this run, else the text."""
    changes = [c for c in diff.changes if c["record"] >= 0]
    if not changes or len(changes) != len(diff.changes):
        return f"{entry['reason']} is not proven: the run cannot name the items that changed"
    if entry["reason"] == "KEY_ORDER":
        if diff.key[1:] in compact:
            return ("KEY_ORDER is not proven: the same event set differs in the compact "
                    "text too, where the key order is the record's")
        if not all(c["list"] for c in changes):
            return "KEY_ORDER is not proven: an item that changed does not read a list"
    elif entry["reason"] == "LIKE_CASE":
        if not all(c["test"] == "like" for c in changes):
            return "LIKE_CASE is not proven: an item that changed is not a LIKE test"
    elif entry["reason"] == "LIST_TEXT":
        if not all(c["list"] for c in changes):
            return "LIST_TEXT is not proven: an item that changed does not read a list"
    return None


def ratchet(entries, base_path):
    """Problems: entries of this tree that the list of the base branch does not hold.
    None when the base has no list (the pull request that adds the gate): nothing to
    compare with, as for the two ratchets of the sufficiency-ratchet job."""
    if os.path.isdir(os.path.dirname(base_path)) and not base_path.endswith(".json"):
        legacy = os.path.join(os.path.dirname(base_path), LEGACY_EXPECTED)
        if os.path.isfile(legacy):       # the base is from before the sidecars
            base_path = legacy
    if not os.path.exists(base_path):
        return None
    base, errors = load_expected(base_path)
    if errors:
        return [Problem("-", f"the expected list of the base cannot be read: {e}", of_list=True)
                for e in errors]
    held = {json.dumps(e, sort_keys=True) for e in base}
    return [Problem(e["rule"], f"expected [{e['variant']}] {e['source']} {e['name']}: the base "
                               "branch does not list this entry as it is here; a new or changed "
                               "expected difference is a human decision")
            for e in entries if json.dumps(e, sort_keys=True) not in held]


# ---- reports -----------------------------------------------------------------


def run(paths, ctx, fixtures=None):
    fixtures = cloud_fixtures() if fixtures is None else fixtures
    results = []
    for path in paths:
        try:
            results.append(check_rule(path, fixtures, ctx))
        except Exception as e:  # noqa: BLE001 - one broken rule must not hide the others
            rel = os.path.relpath(path, SIGMA)
            results.append((rel, 0, [], [Problem(rel, f"cannot check: {type(e).__name__}: {e}")],
                            []))
    return results


def print_report(results, list_problems, ctx, verbose=False):
    ran = ", ".join(ctx.variants)
    failed = []
    for rel, count, differences, problems, weakened in results:
        new = [d for d in differences if d.status != "expected"]
        known = [d for d in differences if d.status == "expected"]
        listed = [p for p in list_problems if p.rule == rel and not p.of_list]
        if not new and not problems and not listed:
            extra = f"; {len(known)} expected difference(s)" if known else ""
            print(f"ok    {rel}: {count} event set(s), same hits as {ran}{extra}")
        else:
            failed.append(rel)
        for d in known:
            tracked = f"; RULE_DEFECTS {d.entry['defect']}" if d.entry.get("defect") else ""
            print(f"known {rel} :: {d.source} {d.kind} {d.name}: [{d.variant}] {d.fault}, "
                  f"expected ({d.entry['reason']}{tracked})")
            if verbose:
                for line in d.lines():
                    print("        " + line)
        for d in new:
            note = f" ({d.note})" if d.note else ""
            print(f"FAIL  {rel} :: {d.source} {d.kind} {d.name}: {d.text()}{note}")
            for line in d.lines():
                print("        " + line)
        for p in problems + listed:
            print(f"FAIL  {rel}: {p.detail}")
        for w in weakened:
            print(f"note  {rel} :: {w['source']} {w['kind']} {w['name']}: [{w['variant']}] "
                  f"weakened: {w['detail']}")
    # A problem of the list that names no rule of this run: the list itself (its
    # form, a second entry), or an entry of a rule file that is not there. It is not
    # one of the rules that were checked, so it has a count of its own.
    checked = {r[0] for r in results}
    other = [p for p in list_problems if p.of_list or p.rule not in checked]
    for p in other:
        print(f"FAIL  {p.rule}: {p.detail}")
    print()
    for variant, why in ctx.skipped.items():
        print(f"NOT RUN: variant {variant}: {why}. Nothing is proven for it "
              "(--require-re2 makes this an error).")
    sets = sum(r[1] for r in results)
    known = sum(1 for r in results for d in r[2] if d.status == "expected")
    if failed or other:
        parts = []
        if failed:
            parts.append(f"{len(set(failed))} of {len(results)} rule(s) have a new difference "
                         "under a variant, or an expected entry that does not hold: "
                         f"{', '.join(sorted(set(failed)))}")
        if other:
            parts.append(f"{len(other)} problem(s) of the expected list name no rule of this "
                         "run (the list itself, or an entry of a rule file that is not there)")
        print("FAILED: " + "; ".join(parts) + ".")
        return 1
    print(f"OK: {len(results)} rule(s), {sets} event set(s), variants {ran}: no new difference; "
          f"{known} expected.")
    return 0


def summary(results):
    """{variant: {platform: {"new": n, "expected": n}}} and the totals."""
    out = {}
    for _, _, differences, _, _ in results:
        for d in differences:
            cell = out.setdefault(d.variant, {}).setdefault(d.platform, {"new": 0, "expected": 0})
            cell["expected" if d.status == "expected" else "new"] += 1
    return out


def write_json(path, results, list_problems, ctx):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({
            "schema": 1,
            "ok": not list_problems and not any(
                r[3] or any(d.status != "expected" for d in r[2]) for r in results),
            "variants": {v: {"ran": v in ctx.variants, "how": HOW[v],
                             **({"not_run": ctx.skipped[v]} if v in ctx.skipped else {})}
                         for v in VARIANTS},
            "rules": len(results), "event_sets": sum(r[1] for r in results),
            "summary": summary(results),
            "differences": [d.as_dict() for r in results for d in r[2]],
            "weakened": [w for r in results for w in r[4]],
            "problems": [{"rule": p.rule, "detail": p.detail}
                         for p in [q for r in results for q in r[3]] + list_problems],
        }, fh, indent=2)
        fh.write("\n")


def write_markdown(path, results, list_problems, ctx):
    lines = ["## Representation variants", ""]
    new = [d for r in results for d in r[2] if d.status != "expected"]
    problems = [q for r in results for q in r[3]] + list_problems
    known = [d for r in results for d in r[2] if d.status == "expected"]
    for variant, why in ctx.skipped.items():
        lines += [f"**NOT RUN**: variant `{variant}`: {why}.", ""]
    if new or problems:
        lines += [f"**FAIL**: {len(new)} new difference(s), {len(problems)} other problem(s).", "",
                  "| rule | case or fixture | variant | fault | items |", "|---|---|---|---|---|"]
        lines += [f"| `{d.rule}` | {d.source} {d.kind} `{d.name}` | {d.variant} | {d.fault} | "
                  + ", ".join(f"`{i}`" for i in d.items).replace("|", "\\|") + " |" for d in new]
        lines += [""] + [f"- `{p.rule}`: {p.detail}" for p in problems]
    else:
        lines.append(f"**OK**: {len(results)} rule(s), {sum(r[1] for r in results)} event set(s), "
                     f"variants {', '.join(ctx.variants)}: no new difference; {len(known)} expected.")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n\n")


# ---- golden probes (detections/SEMANTICS.md) ---------------------------------

# (id, statement, detection, record, {variant: fires}); "default" is the oracle as
# every validator runs it, and a variant that the row does not name gives the
# default answer. The self-test proves each cell. SEMANTICS.md holds the table
# (--write-doc) and names each probe in its text (--check-doc). An id is lower-case
# words joined by hyphens.
PROBES = [
    ("eq-case", "equality is case-sensitive (SQL `=`; Sigma's default is not)",
     {"s": {"verb": "Create"}, "condition": "s"}, {"verb": "create"}, {"default": False}),
    ("eq-list-case", "a list of values is an OR of equalities; each one is case-sensitive",
     {"s": {"verb": ["Create", "Update"]}, "condition": "s"}, {"verb": "update"},
     {"default": False}),
    ("contains-case", "|contains ignores ASCII case (LIKE)",
     {"s": {"verb|contains": "Create"}, "condition": "s"}, {"verb": "create"},
     {"default": True, "cs_like": False}),
    ("startswith-case", "|startswith ignores ASCII case (LIKE)",
     {"s": {"verb|startswith": "CRE"}, "condition": "s"}, {"verb": "create"},
     {"default": True, "cs_like": False}),
    ("endswith-case", "|endswith ignores ASCII case (LIKE)",
     {"s": {"verb|endswith": "ATE"}, "condition": "s"}, {"verb": "create"},
     {"default": True, "cs_like": False}),
    ("wildcard-case", "a wildcard value is LIKE, so it ignores ASCII case; the same "
                      "value without the wildcard does not",
     {"s": {"verb": "CRE*"}, "condition": "s"}, {"verb": "create"},
     {"default": True, "cs_like": False}),
    ("contains-non-ascii", "LIKE folds ASCII letters only",
     {"s": {"name|contains": "ÉTÉ"}, "condition": "s"}, {"name": "été"},
     {"default": False}),
    ("cased-case", "|cased is case-sensitive (GLOB)",
     {"s": {"verb|cased": "Create"}, "condition": "s"}, {"verb": "create"}, {"default": False}),
    ("cidr-like", "|cidr matches an address of the network (a LIKE test on its text)",
     {"s": {"ip|cidr": "192.0.2.0/24"}, "condition": "s"}, {"ip": "192.0.2.77"},
     {"default": True}),
    ("list-equality", "equality on a list never matches (the field is the JSON text)",
     {"s": {"user.groups": "system:masters"}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}}, {"default": False, "multi": True}),
    ("list-contains", "|contains matches inside the JSON text of a list",
     {"s": {"user.groups|contains": "system:MASTERS"}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}},
     {"default": True, "cs_like": False}),
    ("list-quotes", "a value with the JSON quotes of an element matches the text only",
     {"s": {"user.groups|contains": '"system:masters"'}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}}, {"default": True, "multi": False}),
    ("list-element-anchored", "an anchored |re value matches one element of a multi-valued "
                              "field only, not the JSON text of the list",
     {"s": {"user.groups|re": "^system:masters$"}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}}, {"default": False, "multi": True}),
    ("list-longer-element", "neither the value with the JSON quotes of an element nor the "
                            "anchored value matches a longer element that has no quote and "
                            "no line break",
     {"s": {"user.groups|re": ['\\"system:masters\\"', "^system:masters$"]}, "condition": "s"},
     {"user": {"groups": ["system:masters-readonly", "dev"]}}, {"default": False}),
    ("list-quotes-in-element", "as multi, a value with the JSON quotes of an element matches a "
                               "longer element that holds the name in quotes",
     {"s": {"user.groups|re": '\\"system:masters\\"'}, "condition": "s"},
     {"user": {"groups": ['x"system:masters"y', "dev"]}}, {"default": False, "multi": True}),
    ("list-escaped-quote", "the JSON text writes a quote inside an element as `\\\"`, so a "
                           "value with the JSON quotes of an element matches a longer element "
                           "that ends with a quote and the name",
     {"s": {"user.groups|re": '\\"system:masters\\"'}, "condition": "s"},
     {"user": {"groups": ['x"system:masters', "dev"]}}, {"default": True, "multi": False}),
    ("list-blank", "the JSON text has a blank after each `,` and `:`",
     {"s": {"user.groups|contains": '"system:masters", "dev"'}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}},
     {"default": True, "compact": False, "sorted": False, "multi": False}),
    ("list-no-blank", "the text without blanks does not match by default",
     {"s": {"user.groups|contains": '"system:masters","dev"'}, "condition": "s"},
     {"user": {"groups": ["system:masters", "dev"]}},
     {"default": False, "compact": True, "sorted": True}),
    ("list-key-order", "the JSON text keeps the key order of the record",
     {"s": {"rules|re": '\\"verbs\\":\\s*\\[[^\\]]*\\],\\s*\\"apiGroups\\"'}, "condition": "s"},
     {"rules": [{"verbs": ["*"], "apiGroups": [""]}]},
     {"default": True, "compact": True, "sorted": False}),
    ("list-scalars-text", "a scalar element is as JSON writes it (`true`, `null`, a string "
                          "in quotes)",
     {"s": {"v": '[1, true, null, "x"]'}, "condition": "s"}, {"v": [1, True, None, "x"]},
     {"default": True, "compact": False, "sorted": False, "multi": False}),
    ("list-leaf-no-field", "a name below a list is not a field",
     {"s": {"rules.verbs|exists": True}, "condition": "s"}, {"rules": [{"verbs": ["*"]}]},
     {"default": False}),
    ("list-empty-exists", "an empty list is the text `[]`, so the field exists",
     {"s": {"items|exists": True}, "condition": "s"}, {"items": []},
     {"default": True, "multi": False}),
    ("object-empty-exists", "an empty object leaves no field",
     {"s": {"spec|exists": True}, "condition": "s"}, {"spec": {}}, {"default": False}),
    ("object-no-field", "an object with a leaf has no field of its own",
     {"s": {"spec|exists": True}, "condition": "s"}, {"spec": {"a": 1}}, {"default": False}),
    ("object-leaf", "a leaf of an object is a field with a dotted name",
     {"s": {"spec.a": 1}, "condition": "s"}, {"spec": {"a": 1}}, {"default": True}),
    ("list-non-ascii", "the JSON text escapes a non-ASCII character",
     {"s": {"names|contains": "é"}, "condition": "s"}, {"names": ["café"]},
     {"default": False, "multi": True}),
    ("re-case", "|re is case-sensitive",
     {"s": {"verb|re": "Create"}, "condition": "s"}, {"verb": "create"}, {"default": False}),
    ("re-i", "|re|i ignores case",
     {"s": {"verb|re|i": "Create"}, "condition": "s"}, {"verb": "create"}, {"default": True}),
    ("re-i-non-ascii", "|re|i folds a non-ASCII letter too",
     {"s": {"name|re|i": "ÉTÉ"}, "condition": "s"}, {"name": "été"}, {"default": True}),
    ("re-search", "|re is a search, not a match of the whole value",
     {"s": {"apiVersion|re": "v1"}, "condition": "s"}, {"apiVersion": "apps/v1beta1"},
     {"default": True}),
    ("re-anchored", "with `^` and `$`, |re must match the whole value",
     {"s": {"apiVersion|re": "^v1$"}, "condition": "s"}, {"apiVersion": "apps/v1beta1"},
     {"default": False}),
    ("re-dot-newline", "`.` does not match a line break",
     {"s": {"line|re": "a.b"}, "condition": "s"}, {"line": "a\nb"}, {"default": False}),
    ("re-s", "with |s, `.` matches a line break",
     {"s": {"line|re|s": "a.b"}, "condition": "s"}, {"line": "a\nb"}, {"default": True}),
    ("re-m", "with |m, `^` matches at the start of each line",
     {"s": {"line|re|m": "^b"}, "condition": "s"}, {"line": "a\nb"}, {"default": True}),
    ("re-space-class", "`\\s` matches a no-break space in Python re, not in RE2",
     {"s": {"line|re": "rewrite\\sname"}, "condition": "s"}, {"line": "rewrite name"},
     {"default": True, "re2": False}),
    ("re-dollar-newline", "`$` matches before a final line break in Python re, not in RE2",
     {"s": {"line|re": "end$"}, "condition": "s"}, {"line": "the end\n"},
     {"default": True, "re2": False}),
    ("field-name-case", "a field name matches without regard to letter case (SQLite "
                        "columns); check_null_safety.py fails a rule that needs it",
     {"s": {"Verb": "create"}, "condition": "s"}, {"verb": "create"}, {"default": True}),
    ("number-text", "the text of a number does not equal the number",
     {"s": {"code": "200"}, "condition": "s"}, {"code": 200}, {"default": False}),
    ("text-number", "a number does not equal the text of the number",
     {"s": {"code": 200}, "condition": "s"}, {"code": "200"}, {"default": False}),
    ("number-number", "a number equals the number",
     {"s": {"code": 200}, "condition": "s"}, {"code": 200}, {"default": True}),
    ("int-float", "an integer equals the float of the same value",
     {"s": {"code": 200}, "condition": "s"}, {"code": 200.0}, {"default": True}),
    ("like-on-number", "LIKE reads a number as its text",
     {"s": {"code|startswith": "2"}, "condition": "s"}, {"code": 200}, {"default": True}),
    ("re-on-number", "|re reads a number as its text",
     {"s": {"code|re": "^2[0-9][0-9]$"}, "condition": "s"}, {"code": 200}, {"default": True}),
    ("gt-text", "|gt puts a text value above each number (the order of SQLite)",
     {"s": {"n|gt": 5}, "condition": "s"}, {"n": "1"}, {"default": True}),
    ("bool-true", "`field: true` holds on a JSON true",
     {"s": {"flag": True}, "condition": "s"}, {"flag": True}, {"default": True}),
    ("bool-on-text", "`field: true` holds on the text `true` too",
     {"s": {"flag": True}, "condition": "s"}, {"flag": "true"}, {"default": True}),
    ("text-on-bool", "the text `true` does not equal a JSON true (the table holds 1)",
     {"s": {"flag": "true"}, "condition": "s"}, {"flag": True}, {"default": False}),
    ("null-absent", "`field: null` holds on a record without the field",
     {"s": {"verb": "delete", "dryRun": None}, "condition": "s"}, {"verb": "delete"},
     {"default": True}),
    ("null-json-null", "`field: null` holds on a JSON null",
     {"s": {"verb": "delete", "dryRun": None}, "condition": "s"},
     {"verb": "delete", "dryRun": None}, {"default": True}),
    ("null-empty", "`field: null` does not hold on an empty string",
     {"s": {"f": None}, "condition": "s"}, {"f": ""}, {"default": False}),
    ("null-empty-list", "`field: null` does not hold on an empty list (the text `[]`); as "
                        "multi the field has no value, and the item holds",
     {"s": {"f": None}, "condition": "s"}, {"f": []}, {"default": False, "multi": True}),
    ("empty-absent", "an empty string does not match a record without the field",
     {"s": {"verb": "get", "f": ""}, "condition": "s"}, {"verb": "get"}, {"default": False}),
    ("exists-json-null", "`|exists: true` does not hold on a JSON null",
     {"s": {"f|exists": True}, "condition": "s"}, {"f": None}, {"default": False}),
    ("exists-false-absent", "`|exists: false` holds on a record without the field",
     {"s": {"verb": "get", "f|exists": False}, "condition": "s"}, {"verb": "get"},
     {"default": True}),
    ("not-absent", "`not filter` keeps a record without the filter's field (two-valued; "
                   "check_null_safety.py runs the three-valued logic)",
     {"s": {"verb": "delete"}, "f": {"dryRun": "All"}, "condition": "s and not f"},
     {"verb": "delete"}, {"default": True}),
]


def _probe_rule(detection, ident="probe"):
    return sigma_explain.from_docs([{"title": ident, "logsource": {"product": "probe"},
                                     "detection": detection}])


def probe_results(ctx):
    """[(id, statement, {name: fires}, {name: expected})] for "default" and each variant
    that runs."""
    out = []
    for ident, statement, detection, record, expect in PROBES:
        rule = _probe_rule(detection, ident)
        run = Run(rule, rule.sql, [record], ctx)
        got = {"default": bool(run.hits)}
        want = {"default": expect["default"]}
        for variant in ctx.variants:
            got[variant] = bool(run.variant_hits(variant))
            want[variant] = expect.get(variant, expect["default"])
        out.append((ident, statement, got, want))
    return out


def in_force(ctx):
    """{variant: why} for each variant that runs and is NOT in force (see IN FORCE in
    the module text).

    A variant is in force when each probe that names it (a row of PROBES whose
    answers hold the variant) gives the answer that the row declares for it, and one
    of these answers is not the default answer of its probe. Only the cells of the
    variant count: a fault of one variant does not name another one. A probe that
    does not name the variant is not read here; the self-test proves each cell."""
    named = {ident: expect for ident, _, _, _, expect in PROBES}
    results = probe_results(ctx)
    dead = {}
    for variant in ctx.variants:
        rows = [(ident, got, want) for ident, _, got, want in results if variant in named[ident]]
        wrong = [ident for ident, got, want in rows if got[variant] != want[variant]]
        if wrong:
            dead[variant] = ("as this variant, the probe(s) " + ", ".join(wrong) + " do not give "
                             "the answer that the table PROBES declares")
        elif not any(got[variant] != got["default"] for _, got, _ in rows):
            dead[variant] = "no probe that names it gives another answer than the default run"
    return dead


def _rule_value(value):
    """A value of an item as a rule file writes it: text in single quotes (in double
    quotes with escapes when it holds a character that does not print)."""
    if isinstance(value, list):
        return "[" + ", ".join(_rule_value(v) for v in value) + "]"
    if isinstance(value, str) and value.isprintable():
        return "'" + value.replace("'", "''") + "'"
    return json.dumps(value)        # a number, true, false, null; text with escapes


def probe_item(detection):
    """The detection of a probe as text: `field|modifier: value`. With more than one
    selection: the condition, with each selection in brackets in place of its name."""
    def one(selection):
        return ", ".join(f"{field}: {_rule_value(value)}" for field, value in selection.items())
    names = [name for name in detection if name != "condition"]
    if names == [detection["condition"]]:
        return one(detection[names[0]])
    return re.sub(r"\b(" + "|".join(re.escape(name) for name in names) + r")\b",
                  lambda found: "(" + one(detection[found.group(1)]) + ")", detection["condition"])


def probe_record(record):
    """The record of a probe as JSON text; a character that does not print (a
    no-break space) is an escape."""
    text = json.dumps(record, ensure_ascii=False)
    return "".join(ch if ch.isprintable() else f"\\u{ord(ch):04x}" for ch in text)


def _code_cell(text):
    """Text as a code span of a table cell: a `|` is escaped, or it would end the cell."""
    return "`" + text.replace("|", "\\|") + "`"


def probes_table(ctx):
    """(lines, count of cells that are not as PROBES says): the golden probes as a
    Markdown table: the probe, its statement, its detection, its record, and one column
    for the default run and for each variant of VARIANTS. A cell of those columns
    is the answer of this run. For a variant that does not run here
    (re2 without the module) it is the answer that PROBES declares, and print_probes()
    says below the table that the variant did not run. So the table is the same text
    with and without the module while every answer is as declared. A `|` in a
    statement, a detection or a record is escaped: it would end the cell."""
    names = ["default"] + list(VARIANTS)
    lines = ["| probe | statement | detection | record | " + " | ".join(names) + " |",
             "|---|---|---|---|" + "---|" * len(names)]
    declared = {ident: expect for ident, _, _, _, expect in PROBES}
    shown = {ident: (_code_cell(probe_item(detection)), _code_cell(probe_record(record)))
             for ident, _, detection, record, _ in PROBES}
    bad = 0
    for ident, statement, got, _ in probe_results(ctx):
        cells = []
        for name in names:
            wanted = declared[ident].get(name, declared[ident]["default"])
            fires = got.get(name, wanted)
            cell = "fires" if fires else "quiet"
            if fires != wanted:
                cell += " (WANT " + ("fires" if wanted else "quiet") + ")"
                bad += 1
            cells.append(cell)
        lines.append(f"| `{ident}` | " + statement.replace("|", "\\|") + " | "
                     + " | ".join(shown[ident] + tuple(cells)) + " |")
    return lines, bad


def print_probes(ctx):
    lines, bad = probes_table(ctx)
    print("\n".join(lines))
    for variant, why in ctx.skipped.items():
        print(f"\nNOT RUN: variant {variant}: {why}. Its column is what the table PROBES "
              "declares; --self-test proves it where the variant runs.")
    return 1 if bad else 0


# ---- the probe table of detections/SEMANTICS.md ------------------------------

# SEMANTICS.md holds the table of probes_table() between two marker lines, and its
# text names a probe by its id in a code span. In that document a code span of
# lower-case words joined by hyphens (`eq-case`) is always the name of a golden
# probe: write any other such text without a code span.
DOC_BEGIN, DOC_END = "<!-- probes:begin -->", "<!-- probes:end -->"
DOC_NOTE = ("<!-- Generated by detections/check_variants.py --write-doc from its table "
            "PROBES. Do not edit by hand. -->")
_PROBE_NAME = re.compile(r"`([a-z0-9]+(?:-[a-z0-9]+)+)`")


def doc_block(ctx):
    """(the text between the two markers of SEMANTICS.md, the count of cells that are
    not as PROBES declares)."""
    lines, bad = probes_table(ctx)
    return "\n" + "\n".join([DOC_NOTE, ""] + lines + [""]) + "\n", bad


def split_doc(text):
    """(text up to and with the begin marker, the block, text from the end marker), or
    None when the text does not hold each marker one time, in that order."""
    if text.count(DOC_BEGIN) != 1 or text.count(DOC_END) != 1 \
            or text.index(DOC_BEGIN) > text.index(DOC_END):
        return None
    head, rest = text.split(DOC_BEGIN, 1)
    block, tail = rest.split(DOC_END, 1)
    return head + DOC_BEGIN, block, DOC_END + tail


def check_doc(path, ctx):
    """(problems, count of probe names in the text) of the document at `path`.

    A problem is a line of text: the file or a marker is missing; the block between
    the markers is not the table of this run (STALE); the text outside the block
    names a probe that PROBES does not hold; a probe of PROBES has no name in the
    text outside the block (then no statement of the document rests on that row)."""
    rel = os.path.relpath(path, REPO)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as e:
        return [f"MISSING: {rel}: cannot read: {e.strerror or e}"], 0
    parts = split_doc(text)
    if parts is None:
        return [f"ERROR: {rel}: want one line `{DOC_BEGIN}` and, after it, one line "
                f"`{DOC_END}`: the probe table goes between them"], 0
    head, block, tail = parts
    problems = []
    wanted, bad = doc_block(ctx)
    if bad:
        problems.append(f"ERROR: {bad} answer(s) of the golden probes are not as the table "
                        "PROBES declares (the cells with WANT below); run --self-test")
    if block != wanted:
        import difflib
        changed = [line for line in difflib.unified_diff(
            block.splitlines(), wanted.splitlines(), "in the document", "of this run",
            lineterm="", n=0) if not line.startswith(("---", "+++", "@@"))]
        problems.append(f"STALE: the probe table of {rel} differs from the golden probes of "
                        "detections/check_variants.py (the table PROBES); run python3 "
                        "detections/check_variants.py --write-doc\n"
                        + "\n".join("    " + line for line in changed[:12])
                        + (f"\n    ... ({len(changed) - 12} more line(s))" if len(changed) > 12 else ""))
    known = [ident for ident, *_ in PROBES]
    outside = re.sub(r"(?ms)^```.*?^```$", "", head + tail)
    named = _PROBE_NAME.findall(outside)
    for name in sorted(set(named) - set(known)):
        line = 1 + text[:text.index(f"`{name}`")].count("\n")
        problems.append(f"UNKNOWN: {rel} line {line} names the probe `{name}`, and the table "
                        "PROBES holds no such probe. In this document a code span of "
                        "lower-case words joined by hyphens is the name of a golden probe")
    for name in known:
        if name not in named:
            problems.append(f"UNUSED: the probe `{name}` is a row of the table, and no "
                            f"statement of {rel} names it: say what the row proves, or "
                            "delete the probe")
    return problems, len(named)


def print_doc_check(path, ctx):
    problems, named = check_doc(path, ctx)
    rel = os.path.relpath(path, REPO)
    for problem in problems:
        print(problem)
    for variant, why in ctx.skipped.items():
        print(f"NOT RUN: variant {variant}: {why}. Its column was compared with what the "
              "table PROBES declares.")
    if problems:
        print(f"\nFAILED: {rel} does not agree with the golden probes: {len(problems)} "
              "problem(s).")
        return 1
    print(f"OK: {rel}: the table of the {len(PROBES)} golden probes is current, and each of "
          f"the {named} probe name(s) in the text is a row of it.")
    return 0


def write_doc(path, ctx):
    """Put the table of this run between the markers of the document, then check it."""
    rel = os.path.relpath(path, REPO)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as e:
        print(f"MISSING: {rel}: cannot read: {e.strerror or e}")
        return 1
    parts = split_doc(text)
    wanted, bad = doc_block(ctx)
    if parts is None or bad:
        # No marker: nothing says where the table goes. A wrong answer: the table
        # would hold a WANT cell.
        return print_doc_check(path, ctx)
    new = parts[0] + wanted + parts[2]
    if new != text:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(new)
    print(f"{'wrote' if new != text else 'unchanged:'} the probe table of {rel}")
    return print_doc_check(path, ctx)


# ---- self-test ---------------------------------------------------------------


def self_test():
    ctx = Context()
    results = []

    def check(name, cond, detail=""):
        results.append(bool(cond))
        if not cond:
            print(f"self-test FAIL: {name}" + (f": {detail}" if detail else ""))

    for ident, _, got, want in probe_results(ctx):
        check(f"probe {ident}", got == want, f"got {got}, want {want}")
    check("each variant that runs is in force", not in_force(ctx), in_force(ctx))

    # A variant that is switched off is named, and no other variant with it.
    class SortedWithoutKeySort(Context):
        @staticmethod
        def records(variant, raw_events):
            return Context.records("compact" if variant == "sorted" else variant, raw_events)

    class SortedAsDefaultText(Context):
        @staticmethod
        def records(variant, raw_events):
            if variant == "sorted":
                return [sigma_eval.flatten(e) for e in raw_events]
            return Context.records(variant, raw_events)

    class CompactAsDefaultText(Context):
        @staticmethod
        def records(variant, raw_events):
            if variant == "compact":
                return [sigma_eval.flatten(e) for e in raw_events]
            return Context.records(variant, raw_events)

    class DefaultTextIsCompact(Context):
        # The default run reads the text of `compact`: each probe cell of `compact`
        # holds, and no answer of `compact` differs from the default answer.
        @staticmethod
        def default_records(raw_events):
            return Context.records("compact", raw_events)

    class LikeThatFoldsCase(Context):
        def table(self, variant, flat):
            if variant == "cs_like":
                return sigma_eval.EventTable(flat)
            return super().table(variant, flat)

    class Re2ThatIsPythonRe(Context):
        def __init__(self):
            super().__init__()
            self.search = lambda pattern, text: re.search(pattern, text) is not None

    dead = in_force(SortedWithoutKeySort())
    check("a `sorted` variant without its key sort (it is `compact`) is not in force, and "
          "no other variant is named", list(dead) == ["sorted"]
          and "list-key-order" in dead["sorted"] and "list-blank" not in dead["sorted"], dead)
    dead = in_force(SortedAsDefaultText())
    check("a `sorted` variant that writes the default text is not in force, and `compact` "
          "is not named with it", list(dead) == ["sorted"], dead)
    dead = in_force(CompactAsDefaultText())
    check("a `compact` variant that writes the default text is not in force, and `sorted` "
          "is not named with it", list(dead) == ["compact"], dead)
    dead = in_force(DefaultTextIsCompact())
    check("a default run that reads the compact text makes `compact` a variant that is not "
          "in force (its cells hold, and none differs from the default), and no other "
          "variant is named", list(dead) == ["compact"]
          and dead["compact"].startswith("no probe that names it gives another answer"), dead)
    dead = in_force(LikeThatFoldsCase())
    check("a `cs_like` variant whose LIKE folds letter case is not in force, and no other "
          "variant is named", list(dead) == ["cs_like"], dead)
    if "re2" in ctx.variants:
        dead = in_force(Re2ThatIsPythonRe())
        check("an `re2` variant that is Python's re is not in force, and no other variant "
              "is named", list(dead) == ["re2"], dead)

    def judged(detection, sets, entries=(), defects=None):
        rule = _probe_rule(detection, "self-test")
        full = [(s, n, k, e, {"kind": k, "breaks": b} if b else None) for s, n, k, e, b in sets]
        rel, _, differences, problems, weakened = check_rule(
            os.path.join(SIGMA, "T0000", "self_test.yml"), {}, ctx, rule=rule, sets=full)
        listed = judge_expected(differences, list(entries), ctx, {rel}, defects=defects or {},
                                every_rule=True)
        return rel, differences, problems + listed, weakened

    blank = {"s": {"verb": "create", "items|contains": '"group": "all"'}, "condition": "s"}
    record = {"verb": "create", "items": [{"group": "all"}]}
    rel, diffs, problems, _ = judged(blank, [("case", "p", "positive", [record], None)])
    check("a positive that needs the blank is a loss as compact and as sorted",
          sorted((d.variant, d.fault, tuple(d.items)) for d in diffs)
          == [("compact", "loss", ("s.items",)), ("sorted", "loss", ("s.items",))], diffs)
    check("a difference that is not listed is new", all(d.status == "new" for d in diffs))

    filt = {"s": {"verb": "create"}, "f": {"groups|contains": '"system:masters"'},
            "condition": "s and not f"}
    rel, diffs, problems, _ = judged(
        filt, [("case", "f", "filtered", [{"verb": "create", "groups": ["system:masters"]}],
                ["f.groups"])])
    check("a filtered case whose filter reads the quotes of the list text is a gain as multi",
          [(d.variant, d.fault, d.kind) for d in diffs] == [("multi", "gain", "filtered")], diffs)
    entry = {"variant": "multi", "rule": rel, "source": "case", "name": "f", "fault": "gain",
             "lost": [], "gained": [[0]], "items": ["f.groups"], "reason": "LIST_TEXT",
             "why": "the filter reads the quotes"}
    _, diffs, problems, _ = judged(
        filt, [("case", "f", "filtered", [{"verb": "create", "groups": ["system:masters"]}],
                ["f.groups"])], [entry])
    check("a listed difference is expected", [d.status for d in diffs] == ["expected"]
          and not problems, [p.detail for p in problems])
    for name, change, text in (
            ("another fault", {"fault": "loss"}, "the difference changed"),
            ("other items", {"items": ["s.verb"]}, "the difference changed"),
            ("a reason of another variant", {"reason": "LIKE_CASE"}, "is not a reason of the variant"),
            ("an unknown reason", {"reason": "BECAUSE"}, "is not a reason of the variant"),
            ("no why", {"why": " "}, "`why` is empty"),
            ("a why that is still the text of --propose",
             {"why": "TODO: one line, what the rule relies on"}, "`why` starts with TODO"),
            ("a why that starts with TODO after a blank", {"why": " TODO: x"},
             "`why` starts with TODO"),
            ("a why with a tab before TODO and no colon", {"why": "\tTODO x"},
             "`why` starts with TODO"),
            ("a why with a line break before TODO", {"why": "\nTODO x"},
             "`why` starts with TODO"),
            ("other hits", {"gained": [[0], [1]]}, "the hits changed"),
            ("a defect that is not open", {"defect": "K999"}, "is not an open entry")):
        _, diffs, problems, _ = judged(
            filt, [("case", "f", "filtered", [{"verb": "create", "groups": ["system:masters"]}],
                    ["f.groups"])], [dict(entry, **change)])
        check(f"an entry with {name} does not excuse the difference",
              [d.status for d in diffs] == ["new"] and any(text in p.detail for p in problems),
              [p.detail for p in problems])
    _, diffs, problems, _ = judged(
        filt, [("case", "f", "filtered", [{"verb": "create", "groups": ["system:masters"]}],
                ["f.groups"])], [dict(entry, name="gone")])
    check("an entry that shows no difference is stale",
          any("stale" in p.detail for p in problems), [p.detail for p in problems])
    _, diffs, problems, _ = judged(
        filt, [("case", "f", "filtered", [{"verb": "create", "groups": ["system:masters"]}],
                ["f.groups"])], [entry, dict(entry, rule="T0000/gone.yml")])
    check("an entry of a rule that is gone is stale on a run of every rule",
          any("no rule file detections/sigma/T0000/gone.yml" in p.detail for p in problems),
          [p.detail for p in problems])
    _, diffs, problems, _ = judged(
        filt, [("case", "f", "filtered", [{"verb": "create", "groups": ["system:masters"]}],
                ["f.groups"])], [dict(entry, defect="K1")],
        defects={"K1": "### K1. self_test: text"})
    check("an entry with an open defect that names the rule is expected",
          [d.status for d in diffs] == ["expected"] and not problems)
    _, diffs, problems, _ = judged(
        filt, [("case", "f", "filtered", [{"verb": "create", "groups": ["system:masters"]}],
                ["f.groups"])], [dict(entry, defect="K1")],
        defects={"K1": "### K1. another_rule: text"})
    check("an entry whose defect is an open entry of another rule does not excuse the "
          "difference", [d.status for d in diffs] == ["new"]
          and any("the entry K1 of RULE_DEFECTS.md does not name self_test" in p.detail
                  for p in problems), [p.detail for p in problems])

    order = {"s": {"rules|re": '\\"verbs\\":\\s*\\[[^\\]]*\\],\\s*\\"apiGroups\\"'},
             "condition": "s"}
    sets = [("case", "o", "positive", [{"rules": [{"verbs": ["*"], "apiGroups": [""]}]}], None)]
    key_order = {"variant": "sorted", "rule": rel, "source": "case", "name": "o",
                 "fault": "loss", "lost": [[0]], "gained": [], "items": ["s.rules"],
                 "reason": "KEY_ORDER", "why": "Go order"}
    _, diffs, problems, _ = judged(order, sets, [key_order])
    check("KEY_ORDER is proven when the compact text keeps the hit",
          [(d.variant, d.status) for d in diffs] == [("sorted", "expected")] and not problems,
          [p.detail for p in problems])
    _, diffs, problems, _ = judged(blank, [("case", "o", "positive", [record], None)],
                                   [dict(key_order, items=["s.items"])])
    check("KEY_ORDER is refused when the compact text loses the hit too",
          any("KEY_ORDER is not proven" in p.detail for p in problems),
          [p.detail for p in problems])

    two = [("fixture", "two.json", "attack",
            [{"rules": [{"verbs": ["*"], "apiGroups": [""]}]},
             {"rules": [{"verbs": ["get"], "apiGroups": ["apps"]}]}], None)]
    one_of_two = dict(key_order, source="fixture", name="two.json", lost=[[0]])
    _, diffs, problems, _ = judged(order, two, [one_of_two])
    check("an entry for one lost record of a fixture does not excuse a second lost record",
          [(d.variant, d.status, d.lost) for d in diffs] == [("sorted", "new", [[0], [1]])]
          and any("the hits changed: listed lost [[0]], gained []; this run shows lost "
                  "[[0], [1]], gained []" in p.detail for p in problems),
          [p.detail for p in problems])
    _, diffs, problems, _ = judged(order, two, [dict(one_of_two, lost=[[0], [1]])])
    check("an entry that lists each lost record of a fixture is expected",
          [d.status for d in diffs] == ["expected"] and not problems,
          [p.detail for p in problems])

    # A change of hits inside a set that still fires: record 0 holds the list, record 1
    # holds the same text as a string, which no variant changes.
    part = [("fixture", "part.json", "attack",
             [record, {"verb": "create", "items": '"group": "all"'}], None)]
    _, diffs, _, _ = judged(blank, part)
    check("a fixture of two records that loses one hit and still fires is a difference",
          [(d.variant, d.fault, d.lost, d.default_hits, d.variant_hits) for d in diffs]
          == [("compact", "loss", [[0]], 2, 1), ("sorted", "loss", [[0]], 2, 1)]
          and all(d.text().endswith("fires in both, but the hits differ as " + d.variant
                                    + " (2 -> 1); the rule misses the technique on that "
                                    "representation") for d in diffs),
          [(d.variant, d.text()) for d in diffs])
    # The checks above give check_rule() their sets. This one takes each fixture of the
    # cloud MANIFEST as check_rule() gets it (cloud_fixtures(), then event_sets()), and
    # compares its count of records with the JSON list of the file: a gate that reads a
    # fixture as its first record only, in the loader or in event_sets(), fails here.
    fx, many, wrong = cloud_fixtures(), 0, []
    for rule_path in sorted(fx):
        for source, name, kind, raw, _ in event_sets(rule_path, fx)[0]:
            if source != "fixture":
                continue
            with open(os.path.join(REPO, "detections", "cloud", "fixtures", name),
                      encoding="utf-8") as fh:
                doc = json.load(fh)
            if not isinstance(doc, list):
                continue
            many += len(doc) > 1
            if len(raw) != len(doc):
                wrong.append((os.path.relpath(rule_path, SIGMA), name, kind, len(doc), len(raw)))
    check(f"each record of each fixture of the cloud MANIFEST reaches check_rule() ({many} "
          "fixture(s) hold more than one record)", many > 0 and not wrong, wrong)
    _, diffs, _, _ = judged(
        filt, [("fixture", "benign.json", "benign",
                [{"verb": "create", "groups": ["system:masters"]}], None)])
    check("a benign fixture that fires under a variant is a gain, a false positive there",
          [(d.variant, d.fault, d.kind, d.gained) for d in diffs]
          == [("multi", "gain", "benign", [[0]])]
          and diffs[0].text() == "[multi] gain: quiet by default, fires as multi; a false "
                                 "positive there", [d.text() for d in diffs])
    both = {"s": {"a|contains": "X"}, "f": {"b|contains": "Y"}, "condition": "s and not f"}
    _, diffs, _, _ = judged(both, [("case", "b", "positive",
                                    [{"a": "x", "b": "z"}, {"a": "X", "b": "y"}], None)])
    check("a positive set that loses one hit and gains another says both meanings",
          [(d.variant, d.fault, d.lost, d.gained) for d in diffs]
          == [("cs_like", "loss+gain", [[0]], [[1]])]
          and diffs[0].text() == "[cs_like] loss+gain: fires in both, but the hits differ as "
                                 "cs_like (1 -> 1); the rule misses the technique on that "
                                 "representation, and a record that is quiet by default "
                                 "fires there", [d.text() for d in diffs])
    _, diffs, problems, _ = judged(blank, [])
    check("a rule with no case and no fixture is a problem",
          not diffs and ["no sidecar case and no cloud fixture" in p.detail for p in problems]
          == [True], [p.detail for p in problems])
    absent = os.path.join("T0000", "no_such_rule.yml")
    gone = run([os.path.join(SIGMA, absent)], ctx, fixtures={})
    check("a rule file that cannot be checked is a problem of that rule, not a rule that "
          "the run drops", [(r[0], r[1], [p.detail[:14] for p in r[3]]) for r in gone]
          == [(absent, 0, ["cannot check: "])], [(r[0], [p.detail for p in r[3]]) for r in gone])

    weak = {"s": {"verb": "create", "user": "alice", "items|contains": '"group": "all"'},
            "condition": "s"}
    _, diffs, _, weakened = judged(
        weak, [("case", "n", "near-miss", [dict(record, user="bob")], ["s.user"])])
    check("a near-miss that a second item keeps quiet as compact is weakened, not a difference",
          not diffs and sorted(w["variant"] for w in weakened) == ["compact", "sorted"], weakened)
    weak_multi = {"s": {"verb": "create", "user": "alice", "groups|contains": '"admin"'},
                  "condition": "s"}
    _, diffs, _, weakened = judged(
        weak_multi, [("case", "n", "near-miss",
                      [{"verb": "create", "user": "bob", "groups": ["admin"]}], ["s.user"])])
    check("a near-miss that a second item keeps quiet as multi gives no note (the note is "
          "not made under multi)", not diffs and not weakened, weakened)

    corr = sigma_explain.from_docs([
        {"title": "a", "name": "b_a", "logsource": {"product": "probe"},
         "detection": {"s": {"type": "A"}, "condition": "s"}},
        {"title": "c", "correlation": {"type": "event_count", "rules": ["b_a"],
                                       "group-by": ["pid"], "timespan": "5s",
                                       "condition": {"gte": 1}}}])
    events = [{"type": "A", "pid": 1, "timestamp": "2026-01-01T00:00:00Z", "argv": ["x"]}]
    _, _, diffs, problems, _ = check_rule(os.path.join(SIGMA, "T0000", "self_test.yml"), {}, ctx,
                                          rule=corr, sets=[("case", "c", "positive", events, None)])
    check("a correlation rule on a record with a list is refused for multi",
          any("[multi] cannot check" in p.detail for p in problems), [p.detail for p in problems])
    differs = {"s": {"verb": "create", "groups|neq": "dev"}, "condition": "s"}
    _, diffs, problems, _ = judged(
        differs, [("case", "d", "positive", [{"verb": "create", "groups": ["ops"]}], None)])
    check("an item that negates inside itself (`|neq`) on a list is refused for multi",
          not diffs and len(problems) == 1 and "[multi] cannot check" in problems[0].detail
          and "negates inside itself" in problems[0].detail, [p.detail for p in problems])
    _, diffs, problems, _ = judged(
        differs, [("case", "d", "positive", [{"verb": "create", "groups": "ops", "ips": ["a"]}],
                   None)])
    check("the same item on a field that is not a list is checked", not diffs and not problems,
          [p.detail for p in problems])

    base = [dict(entry)]
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "expected.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"schema": 1, "expected": base}, fh)
        check("the ratchet accepts the list of the base", not ratchet(base, path))
        check("a base without the file gives nothing to compare with",
              ratchet(base, os.path.join(tmp, "absent.json")) is None)
        check("the ratchet accepts a list that lost an entry", not ratchet([], path))
        check("the ratchet fails a new entry",
              len(ratchet(base + [dict(entry, name="new")], path)) == 1)
        check("the ratchet fails a changed entry",
              len(ratchet([dict(entry, why="other words")], path)) == 1)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"schema": 1, "expected": [dict(entry), dict(entry)]}, fh)
        check("a second entry for one key is an error", load_expected(path)[1])
        for name, change in (("an entry without its hits", {"lost": None}),
                             ("an entry whose items are not a list", {"items": "f.groups"}),
                             ("an entry with a key that the gate does not read", {"note": "x"}),
                             ("an entry whose why is not text", {"why": 7})):
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"schema": 1, "expected": [dict(entry, **change)]}, fh)
            read, errors = load_expected(path)
            check(f"{name} is an error, and is no entry", errors and not read, errors)

        # The list of the sidecars: one file for each rule, with the owner.
        proof = os.path.join(tmp, "detections", "proof")
        side = os.path.join(proof, os.path.dirname(entry["rule"]),
                            os.path.basename(entry["rule"])[:-len(".yml")] + ".proof.yml")
        os.makedirs(os.path.dirname(side))

        def write_side(*items):
            with open(side, "w", encoding="utf-8") as fh:
                yaml.safe_dump({"expected_differences": list(items)}, fh, sort_keys=False)
        own = sidecar_form(entry, "@owner")
        write_side(own)
        check("the list of a sidecar is the entry, without its owner",
              load_expected(proof) == ([entry], []), load_expected(proof))
        fixture = dict(entry, source="fixture", name="t/attack.json")
        write_side(sidecar_form(fixture, "@owner"))
        check("a fixture is `evidence` in the sidecar, with its path from the root",
              sidecar_form(fixture, "o")["name"] == FIXTURES + "t/attack.json"
              and load_expected(proof) == ([fixture], []), load_expected(proof))
        check("the ratchet reads the sidecars of the base", not ratchet([fixture], proof))
        legacy = os.path.join(tmp, "detections", LEGACY_EXPECTED)
        os.makedirs(os.path.dirname(legacy))
        with open(legacy, "w", encoding="utf-8") as fh:
            json.dump({"schema": 1, "expected": [entry]}, fh)
        check("the ratchet reads the file of a base from before the sidecars",
              not ratchet([entry], proof) and len(ratchet([fixture], proof)) == 1)
        os.remove(legacy)
        for name, items in (("an entry without an owner", [{k: v for k, v in own.items()
                                                            if k != "owner"}]),
                            ("an entry whose owner is the text of --propose",
                             [dict(own, owner="TODO: who accepted it")]),
                            ("an entry that names a rule", [dict(own, rule="T0000/x.yml")]),
                            ("a second entry for one key", [own, dict(own)])):
            write_side(*items)
            check(f"{name} is an error of the sidecar", load_expected(proof)[1])
        with open(side, "w", encoding="utf-8") as fh:
            fh.write("expected_differences: [\n")
        check("a sidecar that is not YAML is an error", load_expected(proof)[1])
        check("a base without sidecars and without the file gives nothing to compare with",
              ratchet([entry], os.path.join(tmp, "other", "proof")) is None)

    # SAME INPUT: the shortcuts name the right run, and change no answer of a probe.
    plain = _probe_rule({"s": {"verb": "create"}, "condition": "s"}, "self-test")
    like = _probe_rule({"s": {"verb|contains": "crea"}, "condition": "s"}, "self-test")
    regex = _probe_rule({"s": {"verb|re": "crea"}, "condition": "s"}, "self-test")
    flat = Run(plain, plain.sql, [{"verb": "create", "user": {"name": "a"}}], ctx)
    listed = Run(like, like.sql, [{"verb": "create", "groups": [{"b": 1, "a": 2}]}], ctx)
    in_order = Run(regex, regex.sql, [{"verb": "create", "groups": [{"a": 1, "b": 2}]}], ctx)
    check("a record without a list has the default input as compact, sorted and multi",
          [flat.input_of(v) for v in ("compact", "sorted", "multi")] == [None, None, None])
    check("a record with a list has an input of its own as compact, sorted and multi",
          [listed.input_of(v) for v in ("compact", "sorted", "multi")]
          == ["compact", "sorted", "multi"])
    check("sorted keys that are the record's order give the input of compact",
          in_order.input_of("sorted") == "compact")
    check("a rule without LIKE has the default input as cs_like, a rule with LIKE has not",
          (flat.input_of("cs_like"), listed.input_of("cs_like"), in_order.input_of("cs_like"))
          == (None, "cs_like", None))
    if "re2" in ctx.variants:
        check("a rule without REGEXP has the default input as re2, a rule with REGEXP has not",
              (flat.input_of("re2"), in_order.input_of("re2")) == (None, "re2"))
    full = Context(shortcuts=False)
    check("without the shortcuts each variant has an input of its own",
          [Run(plain, plain.sql, [{"verb": "create"}], full).input_of(v) for v in full.variants]
          == list(full.variants))
    check("the shortcuts change no answer of a golden probe",
          [got for _, _, got, _ in probe_results(ctx)]
          == [got for _, _, got, _ in probe_results(full)])

    lines, bad = probes_table(ctx)
    cells = [len(re.split(r"(?<!\\)\|", line)) for line in lines]
    check("the probe table has one row for each probe, and each row has the same cells",
          len(lines) == len(PROBES) + 2 and set(cells) == {len(VARIANTS) + 7} and not bad,
          (len(lines), sorted(set(cells)), bad))
    without = Context(variants=[v for v in VARIANTS if v != "re2"])
    check("the probe table is the same text when a variant does not run",
          probes_table(without)[0] == lines)
    check("no probe has the id of another probe",
          len({ident for ident, *_ in PROBES}) == len(PROBES))
    check("no cell of a detection or a record holds a backtick (it would end the code span)",
          not any("`" in probe_item(d) + probe_record(r) for _, _, d, r, _ in PROBES))
    check("a detection is shown as a rule writes it, a record as JSON",
          (probe_item({"s": {"a|re": "x\\s'y", "b": [1, None, True]}, "condition": "s"}),
           probe_item({"s": {"a": "x"}, "f": {"b": ""}, "condition": "s and not f"}),
           probe_record({"a": "é\xa0\n", "b": [None, 1.5]}))
          == ("a|re: 'x\\s''y', b: [1, null, true]", "(a: 'x') and not (b: '')",
              '{"a": "é\\u00a0\\n", "b": [null, 1.5]}'))

    # The probe table of SEMANTICS.md, on constructed documents.
    names = "".join(f"- `{ident}`\n" for ident, *_ in PROBES)
    current = f"# Text\n\n{names}\n{DOC_BEGIN}{doc_block(ctx)[0]}{DOC_END}\n\nMore text.\n"
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "SEMANTICS.md")

        def doc_problems(text):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            return check_doc(path, ctx)[0]

        check("a document with the table of this run and each probe name has no problem",
              doc_problems(current) == [], doc_problems(current))
        stale = current.replace("| quiet | quiet | quiet | quiet | quiet | quiet |",
                                "| fires | quiet | quiet | quiet | quiet | quiet |", 1)
        found = doc_problems(stale)
        check("a table with one changed answer is stale, and the report shows the row",
              len(found) == 1 and found[0].startswith("STALE: ") and "\n    -| `eq-case` | " in found[0]
              and "\n    +| `eq-case` | " in found[0], found)
        check("a table that lost a row is stale",
              [f[:7] for f in doc_problems(current.replace(lines[-1] + "\n", "", 1))] == ["STALE: "])
        check("a document without the end marker is an error",
              [f[:7] for f in doc_problems(current.replace(DOC_END, ""))] == ["ERROR: "])
        check("a document with the markers in the wrong order is an error",
              [f[:7] for f in doc_problems(f"{DOC_END}\n{names}{DOC_BEGIN}\n")] == ["ERROR: "])
        found = doc_problems(current + "A probe that is gone: `eq-letter-case`.\n")
        check("a probe name in the text that is not a probe is a problem",
              len(found) == 1 and found[0].startswith("UNKNOWN: ")
              and "names the probe `eq-letter-case`" in found[0], found)
        found = doc_problems(current.replace("- `eq-case`\n", "", 1))
        check("a probe that the text does not name is a problem",
              len(found) == 1 and found[0].startswith("UNUSED: the probe `eq-case` "), found)
        check("a name in a fenced block, an option and a file name are not probe names",
              doc_problems(current + "`--self-test` `check-me.py` `a_b-c`\n\n```\n`not-a-probe`\n```\n")
              == [])
        os.remove(path)
        check("a document that is not there is a problem",
              [f[:9] for f in check_doc(path, ctx)[0]] == ["MISSING: "])
        import contextlib
        import io
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(stale)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            wrote = write_doc(path, ctx)
        with open(path, encoding="utf-8") as fh:
            check("--write-doc makes a stale document current, and changes no other text",
                  wrote == 0 and fh.read() == current and "wrote the probe table" in said.getvalue(),
                  said.getvalue())
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(current.replace(DOC_BEGIN, ""))
        with contextlib.redirect_stdout(io.StringIO()) as said:
            wrote = write_doc(path, ctx)
        with open(path, encoding="utf-8") as fh:
            check("--write-doc does not write a document without a marker",
                  wrote == 1 and fh.read() == current.replace(DOC_BEGIN, ""), said.getvalue())

    # The closing line of a report: the rules that failed and the problems of the list
    # that name no rule of the run have a count each.
    def closing(report_results, list_problems):
        with contextlib.redirect_stdout(io.StringIO()) as said:
            code = print_report(report_results, list_problems, ctx)
        return code, said.getvalue().strip().splitlines()[-1]

    clean = [(os.path.join("T0000", "a.yml"), 1, [], [], [])]
    not_a_rule = ("problem(s) of the expected list name no rule of this run (the list itself, "
                  "or an entry of a rule file that is not there).")
    second = Problem("-", "detections/proof/T0000/gone.proof.yml expected difference 1: a second entry",
                     of_list=True)
    no_file = Problem(os.path.join("T0000", "gone.yml"), "expected [multi] case f: stale: no "
                                                         "rule file")
    held = Problem(clean[0][0], "expected [multi] case f: `why` is empty")
    check("a problem of the list is not counted as a rule that failed",
          closing(clean, [second, no_file]) == (1, "FAILED: 2 " + not_a_rule),
          closing(clean, [second, no_file]))
    check("a rule that failed and a problem of the list have a count each",
          closing(clean, [held, second])
          == (1, "FAILED: 1 of 1 rule(s) have a new difference under a variant, or an expected "
                 f"entry that does not hold: {clean[0][0]}; 1 " + not_a_rule),
          closing(clean, [held, second]))
    check("a run without a problem ends with OK",
          closing(clean, []) == (0, f"OK: 1 rule(s), 1 event set(s), variants "
                                    f"{', '.join(ctx.variants)}: no new difference; 0 expected."),
          closing(clean, []))

    if ctx.skipped:
        for variant, why in ctx.skipped.items():
            print(f"self-test: variant {variant} NOT RUN ({why}); its probes are not proven")
    if all(results):
        print(f"self-test: all {len(results)} checks hold")
        return 0
    print(f"self-test: {results.count(False)} of {len(results)} checks FAILED")
    return 1


# ---- main --------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(description="Fail a rule whose hits differ when the same "
                                             "records are stored or matched in another way.")
    ap.add_argument("rules", nargs="*", help="rule files (default: every rule)")
    ap.add_argument("--require-re2", action="store_true",
                    help="fail when the re2 module (google-re2) is missing, as CI does")
    ap.add_argument("--expected", metavar="PATH", default=EXPECTED,
                    help="the folder of the proof sidecars, which hold the expected "
                         "differences (default: %(default)s)")
    ap.add_argument("--baseline-expected", metavar="PATH",
                    help="only compare the expected list with the list of the base branch "
                         "(detections/proof of its checkout): fail an entry that it does "
                         "not hold as it is here")
    ap.add_argument("--propose", action="store_true",
                    help="print the expected list that this run shows (for a pull request)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="print the items of each expected difference too")
    ap.add_argument("--json", metavar="PATH", help="write every difference as JSON")
    ap.add_argument("--markdown", metavar="PATH",
                    help="append a Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
    ap.add_argument("--probes", action="store_true", help="print the golden probes, and exit")
    ap.add_argument("--check-doc", action="store_true",
                    help="only compare the probe table of detections/SEMANTICS.md with the "
                         "golden probes of this run, and the probe names of its text with "
                         "the table: fail when they differ")
    ap.add_argument("--write-doc", action="store_true",
                    help="write the probe table of detections/SEMANTICS.md, then check it")
    ap.add_argument("--self-test", action="store_true",
                    help="prove the probes and the gate on constructed rules, and exit")
    args = ap.parse_args()
    ctx = Context()
    if args.require_re2 and ctx.skipped:
        print("ERROR: --require-re2 given but " + "; ".join(ctx.skipped.values())
              + " (pip install google-re2)")
        return 2
    if args.self_test:
        return self_test()
    if args.probes:
        return print_probes(ctx)
    if args.write_doc:
        return write_doc(SEMANTICS, ctx)
    if args.check_doc:
        return print_doc_check(SEMANTICS, ctx)
    if args.baseline_expected:
        entries, errors = load_expected(args.expected)
        compared = ratchet(entries, args.baseline_expected)
        base_detections = os.path.dirname(os.path.abspath(args.baseline_expected))
        if args.baseline_expected.endswith(".json"):     # the file of a base before the sidecars
            base_detections = os.path.dirname(base_detections)
        if compared is None and not os.path.isdir(base_detections):
            # A wrong path must not pass as "the base has no list".
            print(f"ERROR: --baseline-expected {args.baseline_expected}: the folder is not "
                  f"there, and the base tree is not there either (no directory "
                  f"{base_detections}). Give the path of detections/proof "
                  "in a checkout of the base branch.")
            return 2
        if compared is None and not errors:
            print("::notice title=variants-ratchet::the base has no "
                  f"{os.path.relpath(args.expected, REPO)} and no detections/"
                  f"{LEGACY_EXPECTED}; no expected list to ratchet against "
                  f"({len(entries)} entr(ies) here)")
            return 0
        problems = [Problem("-", e, of_list=True) for e in errors] + (compared or [])
        print(f"Expected-difference ratchet against {args.baseline_expected} (the list of the "
              "base branch):")
        for p in problems:
            print(f"FAIL  {p.rule}: {p.detail}")
        unread = [p for p in problems if p.of_list]
        grown = [p for p in problems if not p.of_list]
        if unread:
            # No count of entries here: a list that cannot be read was not compared.
            print(f"\nFAILED: the lists cannot be compared: {len(unread)} problem(s) of the "
                  "expected list of this tree or of the base branch (the FAIL rows above)."
                  + (f" {len(grown)} entr(ies) that could be read are not on the base branch "
                     "as they are here." if grown else ""))
            return 1
        if grown:
            print(f"\nFAILED: {len(grown)} expected difference(s) of the sidecars of "
                  f"{os.path.relpath(args.expected, REPO)} are not on the base branch as they "
                  "are here. A new or changed expected difference is a human decision: the "
                  "maintainer merges the pull request by hand, or the entry goes.")
            return 1
        print(f"OK: each of the {len(entries)} expected difference(s) is on the base branch "
              "as it is here (the list did not grow).")
        return 0
    dead = in_force(ctx)
    if dead:
        print(f"ERROR: variant(s) not in force: {', '.join(dead)}. A variant that changes "
              "nothing, or less than the table PROBES declares, passes rules that it must "
              "fail. No rule was checked.")
        for variant, why in dead.items():
            print(f"  {variant}: {why}")
        return 2
    paths = args.rules or sorted(glob.glob(os.path.join(SIGMA, "*", "*.yml")))
    results = run(paths, ctx)
    entries, errors = load_expected(args.expected)
    list_problems = [Problem("-", e, of_list=True) for e in errors]
    differences = [d for r in results for d in r[2]]
    list_problems += judge_expected(differences, entries, ctx, {r[0] for r in results},
                                    require_re2=args.require_re2, every_rule=not args.rules)
    if args.propose:
        sys.stdout.write(format_expected([d.proposal() for d in differences]))
        return 0
    rc = print_report(results, list_problems, ctx, verbose=args.verbose)
    if args.json:
        write_json(args.json, results, list_problems, ctx)
    if args.markdown:
        write_markdown(args.markdown, results, list_problems, ctx)
    return rc


if __name__ == "__main__":
    sys.exit(main())
