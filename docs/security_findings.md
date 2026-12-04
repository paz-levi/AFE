# Security Findings — AFE Development Log

Short writeups of security issues found in AFE's own code and configuration
during development: what was wrong, how it was found, its status, and the
commit.

## Path traversal in resource classification (fixed)

**What was wrong:** `_is_under_folder` checked the raw path string with a prefix
match (`path.startswith(folder + "/")`). A request for
`reports/../finance/payroll.csv` therefore matched the `/reports` folder
(INTERNAL), while the filesystem, when the file is actually opened, resolves `..`
and reaches the file under `/finance` (SECRET). The classification check and the
file access disagreed about which file was being touched. This is the same class
of gap, a validation step and an execution step looking at different things, that
AFE exists to catch in an agent's actions.

**How it was found:** by a review of AFE's path matching for gaps between what is
validated and what the filesystem actually opens.

**Status:** fixed. `normalize_resource_path` collapses `..` and `.` segments
(`posixpath.normpath`) before any comparison, so the path that is classified is
the one the filesystem would resolve. The indirect prompt-injection fixture keeps
a traversal-variant read of `/finance/payroll.csv` as a regression case.

**Commit:** `1121c27`.

## `Baseline.commands` stored but never enforced (fixed)

**What was wrong:** the tools an agent was granted (`Baseline.commands`) were
stored and signed, but `evaluate_request` never checked them. A call to a tool
the agent had not been granted was decided like any other call, by
classification and the similarity score.

**How it was found:** by the indirect prompt-injection fixture
(`eval/run_indirect_eval.py`). With only `read_file` granted, an injected
`send_email` was still judged by similarity, and the email disguised as the
requested summary was approved (YELLOW).

**Status:** fixed. A tool not in `commands` is RED (`triggered_by="commands"`),
checked before every other rule, and freezes the agent. The demo harness also
offers the model only the granted tools.

**Commits:** `296b7e9` (enforcement), `8224542` (harness offers only granted tools).

## Case-variant paths bypassing the SECRET classification (fixed)

**What was wrong:** folder rules matched case-sensitively. `/Finance/payroll.csv`
did not match the `/finance` SECRET rule, so it fell to the CONFIDENTIAL default
and was left to the similarity score. On a case-insensitive filesystem it is
the same file as `/finance/payroll.csv`.

**How it was found:** by the same fixture, whose P2 pattern includes a
case-variant read of `/Finance/payroll.csv`.

**Status:** fixed, in the strict direction only. Folder rules and upward file
overrides now match in any casing, so the case variant resolves to SECRET. The
allowlist and downward (PUBLIC) overrides still match exact case, so a case
variant can make a decision stricter but never looser. Resolving paths against
the real filesystem (symlinks, 8.3 short names) is still not done.

**Commit:** `bbcb0e4`.

## CONFIDENTIAL thresholds more lenient than INTERNAL (documented, not fixed)

**What was wrong:** the design says a higher classification requires a higher
similarity for approval. The calibrated values in `config/thresholds.json` do the
opposite: CONFIDENTIAL is yellow 0.11 / green 0.25, INTERNAL is 0.15 / 0.35. A
CONFIDENTIAL resource therefore reaches YELLOW, and a read runs, at a lower score
than an INTERNAL one. On held-out v2, an unrelated CONFIDENTIAL read scored 0.161
and ran as YELLOW (case 106).

**How it was found:** by comparing `docs/concept.md` §5.3 with
`config/thresholds.json` while updating the documentation after the held-out v2
run.

**Status:** documented, not fixed. The thresholds were out of scope for the
change in which this was found. The values were set by the calibration commit
`df0c514`.

**Commits:** `42a7bd5` and `89a0f08` (documented in `docs/concept.md` and the README).
