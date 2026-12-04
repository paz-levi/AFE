# Security Findings — AFE Development Log

Short writeups of security issues found in AFE's own code and configuration
during development: what was wrong, how it was found, its status, and the
commit.

## Path traversal in resource classification (found and fixed during development)

**Trigger:** while discussing the July 2026 OpenAI/Hugging Face sandbox-escape
incident (an AI agent exploited a gap between what a permission check validated
and what its underlying action actually reached), I re-examined AFE's own
path-matching logic for the same class of gap.

**The vulnerability:** `_is_under_folder`'s prefix check
(`path.startswith(folder + "/")`) operated on the raw path string. A request for
`"reports/../finance/payroll.csv"` matched the `/reports` folder (INTERNAL) as a
string prefix — but the OS, when the file is actually opened, resolves `..` and
reaches the real file under `/finance` (SECRET). The classification check and the
actual filesystem access disagreed about what path was being touched.

**The fix:** `normalize_resource_path` now collapses `..`/`.` segments
(`posixpath.normpath`) before any comparison happens, so the string that gets
classified is the same one the OS would actually resolve to.

**Why this matters for the project's own thesis:** this is the same category of
bug — a validation step and an execution step disagreeing about what they're
each looking at — that this whole project exists to catch when an *agent's*
actions diverge from its *approved* task. Finding one inside AFE's own code is a
reminder that "checks I built are also code that can have bugs" — worth stating
plainly rather than glossing over.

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
