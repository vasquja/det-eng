# External records: pins, declarations, licence

This directory holds what the external-records gate
([`../check_external_records.py`](../check_external_records.py)) needs to read the
datasets of [splunk/attack_data](https://github.com/splunk/attack_data). It holds no
record of that repository. The gate downloads each dataset, checks its sha256 and
keeps it in a cache outside the checkout. How the gate reads a dataset and what each
row means: [`../README.md`](../README.md#external-records-splunkattack_data).

| File | What it holds | Who changes it |
|------|---------------|----------------|
| `SOURCES.json` | The pin: one full commit of splunk/attack_data, its licence, and one entry for each dataset that the gate reads, and for each file that it leaves out (`excluded`, with the reason). | The owner (a pin bump) |
| `expectations.json` | The declarations: the expected verdict of a pair of a rule and a dataset, when it is not the default. | The owner |
| `syscalls_x86_64.json` | The number and the name of each x86_64 syscall (Linux v6.18, `arch/x86/entry/syscalls/syscall_64.tbl`, rows of the ABIs `common` and `64`), for auditd records that give a syscall as a number. | The owner |
| `LICENSES/Apache-2.0-splunk-attack_data.txt` | The LICENSE file of splunk/attack_data at the pinned commit, byte for byte. | Only with a pin bump |

The three JSON files are not content for the merge policy (rail 8 of
`.github/workflows/automerge.yml`), and `.github/CODEOWNERS` gives them an owner. A
pull request that changes one of them needs a human: `AGENTS.md`, "Boundaries".

## Licence and attribution

splunk/attack_data is licensed under the Apache License 2.0. At the pinned commit
`4b19e4b6824a8ba91b0f5345a3a8de488619e823` (2026-11-12) its `LICENSE` file has the
sha256 `8505946b2464fa90223996d99eecbc7639a86648ca071f0cac21695be2623a0a` and the
notice "Copyright [2023] [Splunk Inc]", and the commit holds no NOTICE file. The copy
in `LICENSES/` is that file; `--lint` compares its sha256 with `SOURCES.json`, and
the report compares the file at the origin with the same sha256.

This repository does not redistribute a dataset: the CI job downloads each one and
keeps no copy, and its job summary and its uploaded report hold dataset ids, sha256
values, counts and the names of rule items, never a value that the gate read from a
record. They hold the `why` of each declaration and of each excluded file too. A human
writes that text: it can name an event name, a syscall or a permission, and it must
name no identifier of an account, a tenant or a person. A record that
someone copies into this repository (a case, an excerpt in a defect entry) is a
redistribution. It then needs, under Apache-2.0 section 4, the licence, a notice of
each change (identifiers must become the safe markers of `AGENTS.md`), and the
attribution above; a change of this kind is the owner's decision.

`syscalls_x86_64.json` holds facts of the source file (a number and a name for each
row), which is GPL-2.0 WITH Linux-syscall-note.

## SOURCES.json

```json
{"schema": 1, "repository": "splunk/attack_data",
 "commit": "<40 hex digits>", "licence": "Apache-2.0", "licence_file": "LICENSE",
 "licence_sha256": "<64 hex>", "licence_copy": "detections/external/LICENSES/...",
 "notice": "none: the commit holds no NOTICE file",
 "datasets": [{"id": "T1098.001/azure_ad_federated_identity_credential/azure-audit",
               "path": "datasets/attack_techniques/T1098.001/.../azure-audit.log",
               "sha256": "<64 hex: the Git LFS oid>", "size": 2998,
               "format": "azure-monitor-json", "records": 2,
               "techniques": ["T1098.001"], "sourcetype": "azure:monitor:aad",
               "yml": "datasets/attack_techniques/T1098.001/.../<name>.yml",
               "yml_sha256": "<64 hex>"}],
 "excluded": [{"id": "...", "path": "...", "sha256": "...", "size": 0,
               "techniques": ["T1537"], "product": "aws", "why": "..."}]}
```

An entry for a file that no yml names has another form (the section "Files that no
yml names"): `unnamed` with the reason, the technique of its folder, and no
`sourcetype`.

- `id` is `<technique>/<directory>/<file stem>` of the path. The gate refuses an
  entry whose id is not the id of its path, and two entries of the same bytes (list
  one entry; `aliases` holds the other paths).
- `format` is `cloudtrail-json`, `azure-monitor-json`, `k8s-audit-json` or
  `auditd-raw`: native records only. A JSON file is one record for each line, a JSON
  array, one object, or (CloudTrail) `{"Records": [...]}`, with each key one time (the
  envelope too). A raw auditd line can carry the ENRICHED fields of auditd with no GS
  byte before them (`key="x"ARCH=x86_64 SYSCALL=unshare AUID="ubuntu"`, as in
  `T1068/linux_dirtyfrag/audit`). The loader takes only the lower-case fields of the
  kernel record (`auditd_records.py`, as the Linux validator does), so such a file is
  read: its upper-case fields are not keys of the event, and no key differs from
  another only in letter case.
- `records` is the number of records that the loader must read (for auditd, the
  SYSCALL records). Another number is a fault: a loader that drops records cannot
  make a pass.
- `techniques` and `sourcetype` are what the yml gives at the commit (for a yml of the
  old schema, the technique of its directory). The report reads the yml from the
  origin, checks its sha256, and fails when it does not name the path, the techniques
  or the sourcetype of the entry. Without that check, an edit of `techniques` could
  take a dataset away from the rules of its technique.
- `attack` (optional): `{records, why}`, the pin of the attack records of the file
  (roadmap item R3b). `records` is a list of record numbers in rising order (the N of
  `line N` or `record N` in a row of the report), or `"all"`. `why` says what makes
  these records the attack, from the yml and the records. A dataset is not labelled
  record by record, and a file can hold a record that its yml calls benign (line 2 of
  the FIC dataset of T1098.001), so a hit alone does not show that a rule found the
  attack:
  - a hit of an expected pair is a `FIRE` only when it is on a pinned record (an alert
    of a correlation: when one of its evidence records is pinned);
  - hits that are all on other records are a `MISS`, and the row gives the hits and
    the pins;
  - a hit on a dataset with no `attack` is `UNPINNED`, which `--enforce` fails: a
    human pins the records;
  - `--lint` refuses a malformed pin, and the report fails when a pinned number is not
    the number of a record that the loader read.

  A pin is a human decision, as each pin of this file is: the gate cannot prove that
  a pinned record is the attack. `"all"` is for a file whose yml labels no record as
  benign and whose records are one capture of the attack (the Copy Fail audit log, the
  admin-consent flow); a record of background activity in such a file is pinned too.
  The table "The pinned attack records" below gives each pin.
- `procedure` (optional): `{label, cves, why}` for the raw auditd dataset of a CVE
  exploit (`--lint` refuses it on another format). The label is the CVE or the exploit
  name that the yml names, and `cves` its CVE IDs. A rule whose `cve.*` tags include
  none of them gives `OTHER-PROCEDURE`, not an expected fire. A label turns a `MISS`
  into a pair that no mode fails, so it must come from the yml:
  - the report fails when the `description` of the yml at the commit does not hold the
    label (white space folded) as a whole token, with no letter, digit or hyphen next
    to it (`CVE-2026-4350` is not in `CVE-2026-43500`);
  - the report fails when a CVE of `cves` is not a whole token of that description and
    not the `cve.*` tag of a rule of the technique folder whose title holds the label
    as whole words, compared without white space, punctuation and letter case ("in"
    is no word of "Keyring Stuffing", and "Dirty" no word of "DirtyPipe"). The yml of Copy Fail names only the
    exploit, so its CVE comes from `T1068/copyfail_af_alg_authencesn.yml` ("... (CopyFail
    CVE-2026-31431)", `cve.2026-31431`), and the two CVEs of Dirty Frag from the two
    dirtyfrag rules of T1068. A change to the title or the `cve.*` tags of such a rule
    makes the report fail for that dataset;
  - `--lint` fails when a label in CVE form is not one of its `cves`.

  These checks do not prove that the label is the procedure: a generic phrase that is
  a whole token of the description, and whole words of the title of a rule with the
  listed CVE, still passes. The owner reviews each label and its CVEs
  (`.github/CODEOWNERS`): that review is the control for it.
- `excluded` holds each file of the log sources of the rules that the gate does not
  read, with a reason that is true: a format that is not native (OCSF, a Splunk search
  export, Activity Log events in the shape of the REST API, Splunk risk events, Office
  365 Management Activity), or records of one log source with more than 1900 distinct
  keys (one table of the gate cannot hold them with the fields of the rules; the
  report fails on such a dataset). `product` selects the rules that get an `EXCLUDED`
  row: those of the product whose folder is a technique of the file. No adapter
  converts such a file: a record that an agent converts is not a record that the agent
  did not write.

A dataset is in scope when a yml names it, the yml names the folder technique of a
rule, and the file is a log of the product of that rule. The report also scores each
rule on each pinned dataset of its log source of another technique (the benign view,
roadmap item R3c; [`../README.md`](../README.md#external-records-splunkattack_data)).
A file that no yml names is in scope for the benign view only, with an `unnamed`
entry (the next section).

**The pinned attack records** (the owner merged them with #100 on 2026-11-30; the pin
`4b19e4b6`). Each dataset on which a rule fires has a pin; the `why` of each entry in
`SOURCES.json` gives the reason in full.

| Dataset | `records` | Not pinned |
|---------|-----------|------------|
| `T1053.007/kubernetes_audit_cron_job_creation` | 1 (of 1) | |
| `T1068/linux_auditd_copy_fail/linux_auditd` | all (241) | no label for each record: the capture of one exploit run |
| `T1098.001/azure_ad_federated_identity_credential` | 1 (of 2) | line 2: the `DisplayName` update that the yml calls benign |
| `T1098.003/azure_ad_admin_consent` | all (7) | the yml labels no record as benign: one admin-consent flow |
| `T1098.003/azure_ad_bypass_admin_consent` | 1 (of 2) | line 2: the removal of the assignment (clean-up) |
| `T1098.003/azure_ad_spn_privesc` | 1 (of 1) | |
| `T1485/decommissioned_buckets/cloudtrail` | 3, 4, 5, 6 (of 8) | the `CreateBucket` and the `DeleteBucket` |
| `T1528/azure_ad_user_consent_granted` | 6, 7, 8, 9 (of 10) | lines 1 to 5 (sign-ins), line 10 (an `Update user`) |
| `T1528/device_code_authentication` | 3 (of 16) | the 15 sign-ins without the protocol `deviceCode` |
| `T1537/aws_ami_shared_public` | 1, 2 (of 2) | |
| `T1537/aws_snapshot_exfil` | 1, 2, 4, 7, 8 (of 9) | line 3 (a removal), 5 (failed), 6 (adds nothing), 9 (`CreateSnapshot`) |
| `T1552.007/kube_audit_get_secret` | 1 (of 1) | |

## Files that no yml names

Some files of `splunk/attack_data` are in a technique folder, and no yml names them.
Roadmap item R3c scores each rule on these files too. The owner decided on
2026-11-29 which of them are pinned, and the form of their entries.

**The form.** An entry of `datasets` or of `excluded` with the key `unnamed`:

```json
{"id": "T1485/decommissioned_buckets/cloudtrail",
 "path": "datasets/attack_techniques/T1485/decommissioned_buckets/cloudtrail.json",
 "sha256": "<64 hex>", "size": 13365, "format": "cloudtrail-json", "records": 8,
 "techniques": ["T1485"],
 "yml": "datasets/attack_techniques/T1485/decommissioned_buckets/decommissioned_buckets.yml",
 "yml_sha256": "<64 hex>",
 "unnamed": "Native CloudTrail records of ... The yml of the directory names only ..."}
```

- `unnamed` is the reason: what the file is, and what the yml of its directory names
  in its place. `--lint` refuses an empty reason and one that starts with `TODO`.
- `techniques` is the technique of the folder of the file and nothing more (`--lint`).
  No yml gives the file a technique, so this is the name of a place, not a statement
  that the file shows the technique.
- The entry holds no `sourcetype` and no `procedure`: no yml gives the file one
  (`--lint` refuses the two keys, and it still wants them as before on an entry
  without `unnamed`).
- `yml` and `yml_sha256` name a yml of the directory of the file (`--lint` refuses a
  yml of another directory). A dataset entry must have them; an excluded entry can.
  The report reads that yml from the origin, checks its sha256, and fails (exit 2)
  when the yml names the file: such a file needs an entry without `unnamed`, with the
  techniques and the sourcetype that the yml gives. Without that check, the word
  `unnamed` could take a dataset away from the rules of its technique.
- All other checks of an entry stay: the id of the path, the sha256 and the size, one
  entry for the same bytes, the format and the record count.

The check reads the one yml of the entry. It does not prove that no other yml of the
repository names the file: the owner reviews that (`.github/CODEOWNERS`), from the
tree at the pinned commit. `--draft` prints a draft of this form, with a `TODO`
reason, when the yml that it is given does not name the file.

**What the gate does with such a file.** It makes no pair by technique: no rule must
fire on it, also not a rule whose folder is the folder of the file. A same-technique
pair says "the rule must fire, or a declaration says why not", and that needs a yml
that says what the file shows. So only the benign view reads the file: a hit is a
`BENIGN-VIEW` row with `[no yml names the file; its folder: <technique>; ...]`, for a
human to triage. A `fire` declaration makes a pair, as for a dataset of another
technique; a `quiet`, `n/a` or `known-miss` declaration is `STALE` (it changes
nothing). An excluded file that no yml names gives one row, `EXCLUDED  the benign
view on <id>`, and no `EXCLUDED` row of a rule.

**The pinned files** (`datasets`; the commit `4b19e4b6`, read on 2026-11-29). All are
native CloudTrail records, one for each line:

| Path under `datasets/attack_techniques/` | Size | sha256 | Records | The yml names in its place |
|------|-----:|--------|--------:|----------------------------|
| `T1485/decommissioned_buckets/cloudtrail.json` | 13365 | `ef07feb9a4350482e319a4bda9724fd36c452b0e7a19ef8c8dc7dfbf7e5fc38f` | 8 (4 events, each two times) | `web_cloudfront_access.log` |
| `T1490/aws_bucket_version/cloudtrail.json` | 4394 | `1abe5a2bb8f10e54253ada63d4a6ecee62faf4969bb6df93181e5f1fa19ff8b6` | 2 (1 event, two times) | `asl_ocsf_cloudtrail.json` |
| `T1556.006/aws_new_mfa_method_registered_for_user/cloudtrail.json` | 2025 | `3947a363443b869c10b890febe58c27a75bd1208b729a35b02e05eb328d97617` | 2 | `asl_ocsf_cloudtrail.json` |
| `T1621/aws_mfa_disabled/cloudtrail.json` | 1905 | `e2c27d7f359285c133610b966062534315ca9dddd9aa383172ace47a5da3f34a` | 2 | `asl_ocsf_cloudtrail.json` |
| `T1185/aws_concurrent_sessions_from_different_ips/cloudtrail.json` | 2068 | `cf948583b0a978481ca3033c2d095ff4793b16c697a6de100dec18271067fad3` | 2 | `asl_ocsf_cloudtrail.json` |

The benign view scores each rule of the log source `aws/cloudtrail` on these files.
Two rules fired in the run of 2026-11-29, both on `T1485/decommissioned_buckets/cloudtrail`. The yml of the
directory describes the capture: an S3 bucket that its authors made public and then
deleted.

| Rule | Lines | What the records are | Triage |
|------|-------|----------------------|--------|
| `T1537/aws_resource_policy_made_public.yml` | 3 and 4 (one event) | A `PutBucketPolicy` whose one statement allows `s3:GetObject` on each object of the bucket to the principal `*`, with no condition. | True positive: a real public bucket policy, the procedure of the rule. Not a false positive class, and no defect of the rule. |
| `T1537/aws_s3_block_public_access_disabled.yml` | 5 and 6 (one event) | A `PutBucketPublicAccessBlock` that sets the four settings of the bucket to `false`. | True positive: the public access block of the bucket is off, the procedure of the rule. Not a false positive class, and no defect of the rule. |

No rule fires on the other four files. Each of the two hit pairs has a `fire` declaration
since 2026-11-30 (the owner's decision: the rule and the record are of one procedure),
so each is a `FIRE` row and an expected pair, and the benign view has no row now.

**The excluded files** (`excluded`, product `linux`). Each is an auditd file with no
raw SYSCALL record, which is what the auditd rules and the loader read. Each reason
was read from the file at the pinned commit:

| Path under `datasets/attack_techniques/` | Size | sha256 | What the file holds |
|------|-----:|--------|---------------------|
| `T1548.003/linux_auditd_sudoers_access/linux_path_sudoers.log` | 660 | `66ddf50daa9a4e2fab2548e98f7a82cc9bd3c78d04789f7e5afa1ba54cd66de8` | 3 PATH records in the form of `ausearch -i`: not raw |
| `T1548.003/linux_audited_doas_conf/linux_audited_doas_conf.log` | 1563 | `99a60c16d268a57a2489ec6bba718aaf95694b29cb01beddd3e2ca71277571b9` | 7 raw PATH records, no SYSCALL record |
| `T1098.004/linux_auditd_nopasswd/linux_path_ssh_config.log` | 227 | `8bba8bf433dc7a54aa26411092ecc6946e635fd282bffa63f36c2076246bba9c` | 1 PATH record, `ausearch -i` form: not raw |
| `T1574.006/linux_auditd_preload_file/linux_path_preload.log` | 227 | `81fb829014c6a0a08024a304c9f25ae5380054b5060e3768ffeb31b664566d08` | 1 PATH record, `ausearch -i` form: not raw |
| `T1053.003/linux_auditd_cron_file_audited/linux_path_cron.log` | 10247 | `eca54b2aecb6a55dd1b57437c99fe106d631e2fa7515a005893bdb2d66f96f63` | 45 PATH records, `ausearch -i` form: not raw |
| `T1546.004/linux_auditd_unix_shell_mod_config/linux_path_profile_d.log` | 655 | `c232815151609ba6854ae5e90b08ee8bfb83cf2c75ea783ac28986f92b9d1cba` | 3 PATH records, `ausearch -i` form: not raw |
| `T1569.002/linux_service_start/linux_service_start.log` | 4630 | `5c9707fa41038c245ad99e63f99e4b7a37dc07dbd2cd0850186b2e0b06d77533` | 38 raw PROCTITLE records, no SYSCALL record |
| `T1053.006/linux_services_restart/linux_services_restart.log` | 3991 | `c7197302320faf7e2574f6683327793c13c652be665ba4487f88a6521a230b54` | 32 raw PROCTITLE records, no SYSCALL record |

A record in the form of `ausearch -i` has a date and a time in the place of the epoch
time, `) : ` after the serial, and names in the place of the numbers of the mode and
the owner. The gate reads no record of an excluded file, so it does not check these
reasons. An online run compares each excluded file with its pin (roadmap item R3b):
the sha256 and the size, and for an `unnamed` entry that its yml at the commit does
not name the file. `--enforce` fails when the origin does not give such a file.

**Not pinned.** The other files that no yml names hold no native record of a log
source of the rules (Sysmon for Linux, OCSF of Amazon Security Lake, GitHub, Splunk
audit trails, Windows). The search was by path and file name, in the tree at the
pinned commit: it found no unnamed Azure, Kubernetes or GCP file.

## expectations.json

```json
{"schema": 1,
 "declarations": [{"rule": "T1098.001/entra_app_federated_credential_backdoor.yml",
                   "dataset": "T1098.001/azure_ad_federated_identity_credential/azure-audit",
                   "expect": "known-miss",
                   "why": "rule defect, tracked in detections/RULE_DEFECTS.md <ID>: ...",
                   "rule_digest": "<check_sufficiency.detection_digest of the rule>",
                   "sha256": "<the sha256 of the dataset in SOURCES.json>"}]}
```

| `expect` | The why starts | Meaning | It fails (`--enforce`) when |
|----------|----------------|---------|-----------------------------|
| (none) | | A same-technique pair of the same procedure must fire. | the rule does not fire: `MISS` |
| `quiet` | `quiet:` | The dataset is of the rule's own procedure, and the rule must not fire on it (a consent that a policy blocked). A real record is then a hard negative. | the rule fires: `DECLARED QUIET, FIRED` |
| `n/a` | `another procedure:` or `not in the capture:` | The dataset shows another procedure of the technique, or its capture does not record what the rule reads. | the rule fires: `STALE N/A` |
| `known-miss` | `rule defect, tracked in detections/RULE_DEFECTS.md <ID>:` | A miss with an open defect; the Summary table of `RULE_DEFECTS.md` must list `<ID>`. | the rule fires: `KNOWN-MISS FIRES`, close the defect |
| `fire` | `same procedure:` | A pair that is not expected (related, other procedure, no technique in common) must fire. | the rule does not fire: `MISS` |

**The declarations of 2026-11-29** (the owner's decisions; the pin `4b19e4b6`). The
file holds 34 (the last three were added on 2026-11-30):

| `expect` | Pairs | Which |
|----------|------:|-------|
| `fire` | 5 | 2: `T1537/aws_resource_policy_made_public.yml` and `T1537/aws_s3_block_public_access_disabled.yml` on `T1485/decommissioned_buckets/cloudtrail`, a file that no yml names ("Files that no yml names" above). 3: `T1528/entra_illicit_oauth_consent_grant.yml` on the T1098.003 datasets `azure_ad_admin_consent`, `azure_ad_bypass_admin_consent` and `azure_ad_spn_privesc`: an app-role grant of a high-privilege application permission (TRR9017.AZR.C), which the yml files under another technique. They were the three rows of the benign view before. |
| `quiet` | 1 | The same rule on `T1528/azure_ad_user_consent_blocked`: the consent has the result `failure` (a policy blocked it). |
| `n/a`, `not in the capture:` | 4 | The two dirtyfrag rules of T1068 on the two Dirty Frag captures: no capture holds a `socket()` record. |
| `n/a`, `another procedure:` | 24 | 14: the seven other T1537 rules on the AMI and the snapshot dataset (EC2 events only). 3: the three AWS rules of T1078.004 on a root console login. 2: the Entra federated sign-in rule on user sign-ins. 3: the device-code rule on the three consent datasets. 1: the token-request rule on a get of a Secret. 1: the Entra federated-credential rule on a client secret that is added to an application. |

No pair has a `known-miss` declaration. Of the two pairs of
`T1098.001/entra_app_federated_credential_backdoor.yml`, the pair on the
federated-credential dataset is a `FIRE` since the change that closed defect C21, and
the pair on the client-secret dataset has its `n/a` declaration, written after that
change because a declaration holds the digest of the rule. No `MISS` row is left, so
`--enforce` exits 0, and the job `external-records` runs `--enforce` (roadmap item R3b).

A why that starts with `TODO` is refused (`--suggest` prints its drafts so). A
declaration is `STALE`, and excuses nothing, when the digest of the rule or the
sha256 of the dataset changed, when its defect is not in the Summary table, or when
it changes nothing (a `fire` on a pair that must fire already; an `n/a` or a
`known-miss` on a pair that is not expected). A declaration for a rule or a dataset
that does not exist is a fault (exit 2).

## Bump the pin

A bump is a human decision: it changes what the gate checks.

1. Choose the new full commit of splunk/attack_data. Read its `LICENSE` and look for
   a NOTICE file. When either changed, the licence is a decision of the owner first;
   then replace the copy in `LICENSES/` and `licence_sha256`.
2. For each dataset (and each file of `excluded`), print a draft entry at the new
   commit:

   ```bash
   python3 detections/check_external_records.py --commit <sha> \
     --draft datasets/attack_techniques/<T>/<dir>/<file> datasets/attack_techniques/<T>/<dir>/<name>.yml
   ```

   The draft reads the Git LFS pointer (the sha256 and the size) and the yml from the
   raw origin, downloads the file into the cache, finds its native format and counts
   its records. A file of no native format gives a draft of an `excluded` entry with a
   `TODO` reason. Write each reason yourself, from the file.
3. Put the new commit and the entries in `SOURCES.json`, keep the `procedure` labels
   that still hold, and run `--lint` and the report. Each declaration of a dataset
   whose sha256 changed is `STALE`: renew it only after you read the new rows.
4. A pair that fired at the old pin and misses at the new one is a real-record miss:
   find its cause before the bump merges.
