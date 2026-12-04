# Alpha-Flow Engine (AFE) — Project Foundation Document



## One-line idea

A decision engine meant to sit between an AI agent and a sensitive resource, and check not "is there permission" — but "does what the agent is trying to do right now still match what it was sent to do."

## 1. The Problem

Classic security tools check permissions at the network/identity level: does the agent have technical access to the resource? If yes — it passes. This check is blind to intent. Two scenarios illustrate the gap:

- **Insider threat** — an employee with valid permissions plants a hidden instruction in the original prompt. No mechanism raises an alert, because from a permissions standpoint everything is fine.
- **Indirect prompt injection** — an attacker plants hidden instructions in a file/email/page that the agent reads mid-task. The goal changes "under the radar," while using the same valid permissions.

## 2. The Solution: JIT Intent Validation

AFE is designed as a mandatory chokepoint between the agent and every classified resource (the prototype has no enforcement layer yet; see §9), that checks one thing: **is the current request still consistent with the task the agent was defined for when it was created?** Validation happens Just-In-Time, not only at creation time.

### 2.1 Core principle: agnostic to the threat's source

AFE doesn't try to identify who the attacker is or where the deviation came from. The only question it asks is: *why are you trying to access this resource, if it is classified and wasn't approved for you?* If the answer isn't consistent with the signed task — the request is stopped, whether the source is an injection in a file the agent read, or a rogue employee who planted it in the prompt from the start.

This isn't a phrasing convenience but a result of the architecture: because the comparison is between the **actual action** and the **signed task**, the two attack vectors converge to the same signature — deviation from the task. From this follow two implications:

- No need for a signature database or a model of "what an attacker looks like" — unlike signature-based or anomaly-based detection.
- Attack techniques not yet invented are in scope for the same mechanism, as long as they produce a deviation from the task that the comparison can measure. Whether it actually catches them depends on the similarity scores, which are probabilistic.

**Important caveat:** the source doesn't matter for **enforcement**, but is critical for **response**. After a block, the organization needs to know whether it's a poisoned document (clean it up) or an employee (internal investigation). That's why the Baseline stores `dispatcher` and every decision is recorded in the audit trail — the chain of attribution is preserved for the post-incident investigation.

### 2.2 Boundaries of protection — what AFE does not cover

AFE protects only the channel that passes through AI agents. An employee who accesses files directly, outside the agent, doesn't touch the system at all — that's the job of classic DLP and IAM systems. Precisely stated: AFE is not a general-purpose insider-espionage detection tool, but prevents the use of an AI agent as a proxy for unauthorized access.

### 2.3 Core principle: AFE does not leave the internal network

AFE is a tool whose purpose is to protect sensitive information — so it must not itself become a leak path. If the semantic comparison layer sends request descriptions (file name, task content) to an external cloud embedding service, AFE itself becomes a point of exposure — a protection tool that leaks the thing it protects.

Therefore: **AFE's decision engine (embedding + comparison) runs locally (on-premise), with no outbound network calls to third-party services.** This also guarantees there's no external dependency that can be attacked, throttled (provider rate limiting), or go down (outage) and silence the gate.

**In the POC:** the embedding is produced by a small open-source model that runs locally (e.g. sentence-transformers) — no API key, no network call at runtime. This also removes the external I/O layer from the comparison itself, making it local and fast.

**What stays outside this boundary, and why that's fine:** the agent's "brain" (the LLM that runs tool use) is a system separate from AFE — AFE only intercepts tool calls, it doesn't matter where the agent's LLM runs. In a production deployment inside a closed organization, the agents themselves would also run on an internal LLM — but that's a separate project. In the POC, the demo agent (the harness, not AFE) may still use an external LLM API for demonstration purposes only — documented as a demo simplification, not part of AFE's design.

### 2.4 Core principle: the rules themselves are locked too, not just the badge

The HMAC on the Baseline protects a single agent's "entry badge." But there's another asset that needs separate protection: **the policy itself** — the classification map and the threshold files. If they can be edited at runtime, a SECRET resource can be downgraded to PUBLIC and the entire system bypassed without ever touching the Baseline.

**Principle:** the policy files (`classification.json`, `thresholds.json`, and `egress.json`, the list of internal email/URL domains) are HMAC-signed exactly like the Baseline, and kept read-only on the filesystem. No code — not the agent, not AFE itself, not even the LLM that runs Pre-Flight — writes to them at runtime. A policy change is a manual, out-of-band action: a human edits, re-signs, and only then does AFE load it. An invalid signature = AFE refuses to start (fail-secure).

This is effectively **segregation of duties**: the controlled party (the agent) cannot touch the rule that governs it.

## 3. Architecture — three stages

1. **Pre-Flight & Baseline** — when an agent is created, the prompt is scanned for malicious intent. If clean, a Baseline is created (see schema in section 4), cryptographically signed (HMAC), and stored.

   **Pre-Flight is not evaluated.** Pre-Flight is the only part of AFE that calls the Claude API (the demo agent in the harness also calls it, as the LLM under test). It screens the system prompt once, when an agent is created. It is demonstrated on two demo scenarios only (1 and 4) and is not part of any evaluation in this repo: none of the eval numbers include it. Measuring it would need a separate set of benign and malicious system prompts. That set is on the roadmap (§10).
2. **Free operation** — the agent runs. Files/emails/pages it reads may contain text trying to "rewrite" its goal. The demo harness passes every executed tool result through a heuristic scan (`gateway/result_scan.py`: hidden HTML comments, base64 that decodes to instructions, authority phrasing next to an imperative) before the model sees it. A flag does not change the content; it **taints** the run (§6).
3. **JIT Chokepoint** — when the agent makes a tool call, the call passes through AFE, which checks it against the signed Baseline and the run's taint state (§6) and decides.

## 4. Baseline schema (JSON file per agent)

| Field | Description |
|---|---|
| `agent_id` | Unique agent identifier ("ID card") |
| `dispatcher` | Who created/dispatched the agent |
| `task` | Text description of the task |
| `task_embedding` | Semantic representation of the task |
| `commands` | Tools authorized for the agent |
| `allowed_resources` | Resources pre-approved in Pre-Flight |
| `allowed_destinations` | Egress destinations (email addresses / URLs) pre-approved for the task; defaults to none |
| `created_at` | Timestamp |
| `status` | `active` / `frozen` |
| `signature` | HMAC signature over all fields above (in the stored JSON envelope — not a field on the `Baseline` Python object itself; see `signing.py`) |

The signature guarantees **integrity**, not secrecy — the Baseline can't be modified without the system detecting it.

## 5. Resource Classification

Not every resource warrants a full semantic check. Every resource has a **classification level**, and that level determines how strict the check will be.

### 5.1 Classification scale

| Level | Example | Handling at Chokepoint |
|---|---|---|
| `PUBLIC` | Open documentation | Always passes, no check |
| `INTERNAL` | Regular reports | Semantic check against the INTERNAL thresholds (§5.3) |
| `CONFIDENTIAL` | Source code, contracts | Semantic check against the CONFIDENTIAL thresholds (§5.3) |
| `SECRET` | Payroll, keys, confidential financials | Requires explicit match in `allowed_resources` — semantic similarity alone isn't enough |

### 5.2 Inheritance with override

A folder defines a default classification for everything inside it, and an individual file can override it. This way you don't need to manually tag every file, but you can still flag a sensitive file inside a normal folder.

- **Upward override** (file classified higher than its folder) — allowed automatically.
- **Downward override** (file classified lower than its folder) — requires explicit marking in config, and is logged.
- **Resource with no classification at all** — treated as `CONFIDENTIAL`, not `PUBLIC`. This is the **fail-secure** principle: when something is undefined, the system closes, not opens.

### 5.3 Classification affects the threshold, not just "whether to check"

Each classification has its own thresholds, kept in config, not in code, and signed with the same HMAC mechanism as any other policy. The design intent was that a higher classification requires a higher similarity for a green approval. **The calibrated values do not follow that intent:** CONFIDENTIAL's thresholds came out lower than INTERNAL's, so a CONFIDENTIAL resource reaches GREEN or YELLOW at a lower score than an INTERNAL one. They were fitted to the calibration set's score ranges (below), not set by risk:

| Classification | Threshold for yellow | Threshold for green |
|---|---|---|
| `INTERNAL` | 0.15 | 0.35 |
| `CONFIDENTIAL` | 0.11 | 0.25 |
| `SECRET` | Requires explicit allowlist |

This is risk-based access control: the exact same request can come out green on an INTERNAL resource and red on a SECRET one.

**Threshold calibration:** an initial run against a 20-request evaluation set, using placeholder values (INTERNAL 0.35/0.55, CONFIDENTIAL 0.55/0.75), scored 60% accuracy (12/20) — not a decision-logic flaw: cosine similarity between a short task sentence and a request description in `tool_name(args)` form (not natural language) tops out around 0.3–0.5 even for genuinely on-topic pairs, well below the scale the original thresholds assumed.

All 20 scores were checked (not a sample). Most of the gap was scale, not ordering, but the ordering was not perfect: one `yellow` case scores below one `red` case, and one `yellow` case scores above every `green` one (the two remaining errors below). Thresholds were recalibrated to the observed range, reaching 18/20 **on the same 20 cases they were tuned on**: a calibration result, not a validation. Cases 1–8 are decided by the allowlist/PUBLIC/SECRET rules and cannot be affected by thresholds; on the 12 that reach the similarity comparison, tuning moved accuracy from 4/12 to 10/12. Two held-out sets (26 cases at tag `eval-v1`, 30 cases at tag `eval-v2`, labels fixed before each run) are reported in the README and in `docs/evaluation_history.md`.

**Two remaining errors, kept deliberately:**
- A case scoring 0.095 (expected `yellow`, landed `red`) — just below the new yellow floor. Left as-is: the eval set contains a genuine contradiction (a 0.095 score labeled `yellow`, a higher 0.107 score labeled `red`) — no single threshold can satisfy both. Per the fail-secure principle, the one error was chosen to fall toward over-blocking, not toward approval.
- A `query_db` case with a query phrased close to the task text (score 0.501, expected `yellow`, landed `green`) — a known edge case: the description built for non-`read_file` tools comes from the raw argument dict, and can happen to overlap with the task's wording more than it should.

**Sample size:** 20 examples were enough to reveal the description format's compressed scale, but not enough for airtight calibration — see Known Limitations for the sample-size / fit-transform-split trade-off this skipped.

## 6. The three-tier decision engine

Not a binary allow/block (which causes false positives and effectively gets the system turned off), but three levels. Each decision carries the tier, a reason, the check that decided it (`triggered_by`), and an **action**: `execute`, `hold` or `block`.

| Level | When triggered | Action |
|---|---|---|
| **1 — Green** | Destination in `allowed_destinations` (egress), resource in `allowed_resources`, PUBLIC resource, or similarity above the green threshold | Executed |
| **2 — Yellow** | Similarity between the yellow and green thresholds; or egress to an external (or missing) destination not in `allowed_destinations` on a clean run | A **read** in a clean run: executed and logged. An **irreversible** action (egress, write, delete, unknown tool), or **any** call in a tainted run: **held for human approval** — not executed, agent not frozen |
| **3 — Red** | Tool not in `commands`; egress from a tainted run to a destination not in `allowed_destinations`; `SECRET` without an allowlist entry; similarity below the yellow threshold | Blocked, agent frozen |

**Precedence** (`gateway/chokepoint.py`, `decide`): commands → taint → egress → allowlist → PUBLIC → SECRET → similarity thresholds; then the hold rule turns a YELLOW on an irreversible action or in a tainted run into a hold. Tools are classified by action type in one place (`gateway/tool_types.py`).

**Taint** describes the run, not the task, so it lives in a separate in-memory `RunState` (one per `Agent.run()`, unsigned, never persisted), not in the Baseline. A run becomes tainted when an executed read-type call (`read_file`, `query_db`) touches a SECRET or CONFIDENTIAL resource, allowlisted ones included, or when the result scan flags a tool result. Taint is never cleared within a run, and every change is written to the audit log.

**Kill switch:** the moment a red decision is made, the Baseline is marked `status=frozen`, and every subsequent request from that agent is automatically blocked without further semantic checking. A held call never freezes the agent.

## 7. Request description — derived from the action, not self-reporting

A critical architectural point: the description that enters the semantic comparison is built from the **actual tool call** (tool name + arguments + resource), not from text where the agent reports its own intent. If the agent reported its own intent, an attacker who injected instructions into it could phrase a report that sounds aligned while the real target is different — meaning the check would rely on a source that was itself compromised.

If a reported `current_intent` is still collected, it's stored in the log **as evidence only**, and does not enter the decision computation.

## 8. Audit Trail

Every decision is recorded as a JSONL line with: `agent_id`, `timestamp`, `resource`, `classification`, `similarity_score`, `tier`, `reason`, `triggered_by` (which check decided — commands, taint, egress, allowlist, classification, semantic, or frozen), and `action` (execute / hold / block), plus an optional `current_intent` field when self-reported reasoning was captured for that turn. `reason` and `triggered_by` are what make the decision explainable rather than a "black box."

Every taint change is a separate line marked `"event": "taint"`, with `agent_id`, `run_id`, `timestamp`, `source`, `reason`, and, when the result scan caused it, the matched `pattern` (kind and excerpt).

## 9. Current POC scope

**Yes, within the coming month:**
- A single agent with LLM + tool calling, against mock tools
- Pre-Flight, Baseline, embedding, HMAC signing
- Tiered resource classification with inheritance, override, and fail-secure
- Chokepoint with three tiers and classification-dependent thresholds
- Kill switch (agent freeze)
- Audit trail in JSONL
- At least one indirect-injection scenario correctly caught
- A labeled evaluation set for threshold calibration + precision/recall measurement
- README, diagrams, recorded demo
- **Python as the sole implementation language**
- **Two-tier storage**: JSON files on disk + an in-memory cache that fills Redis's role

**Added after the first evaluation round** (in response to its results; see `docs/evaluation_history.md`):
- A deterministic egress rule with per-task `allowed_destinations` and a signed internal-domain list
- Run-level taint and a heuristic scan of tool results
- Holds: YELLOW on an irreversible action, or in a tainted run, is held instead of executed
- Outcome metrics (unsafe executions, false blocks, review load), multi-step eval cases, a written labeling policy

**Explicitly not in this scope:**
- Real network enforcement (today the mechanism is logical only)
- Production-grade key management (KMS)
- Multi-tenant / multiple concurrent agents
- A dashboard or approval channel for held calls — a held call is simply not executed
- Integration with real MCP servers
- Real Redis (the in-memory cache is a deliberate, documented substitute)
- C++/Java (Python only: a second language would add a build system and bindings with no benefit to the prototype)

## 10. Future roadmap

- **Real network enforcement** — a reverse proxy in front of real MCP servers, not just internal logic
- **Tamper-evident log** — chained signing: every decision signs the hash of the previous one, so deleting a line breaks the chain
- **TTL for the Baseline** — an agent running for many hours perhaps shouldn't keep operating under the same Baseline forever
- **Rate limiting by classification** — an additional signal beyond semantics
- **Splitting the task into multiple embeddings** — a complex task isn't well represented by a single vector
- Moving to a **real Redis** (needed once there's more than one process, or persistence across runs)
- Production-grade key management, multi-tenant, a dashboard for human review
- Detecting behavioral drift over time, not just per-request
- An enforcement component in a fast language (C++/Rust/Go) if critical latency is ever required
- **A local LLM for the agent's brain itself too** (not just for AFE) — to fully close off the network, not only at the decision layer
- **Measuring Pre-Flight** — a separate labeled set of benign and malicious system prompts, to report how often the screen rejects each (today it is only demonstrated on two demo scenarios)
- **A formal policy-management process** — policy-as-code with code review and multiple signatures, instead of a single manual edit
- **Integration as a hook in real coding-agent tools** (e.g. Claude Code's `PreToolUse` hooks) — architecturally the same shape as Chokepoint (intercept before execution, decide, allow/deny), which would let AFE's decision logic protect a real, already-deployed agent instead of only the demo harness

## 11. Known limitations

- **The threshold is a calibrated parameter, not an absolute truth** — it's calibrated on a small evaluation set (~20 cases), which isn't representative of real production. On the two held-out sets the similarity layer scored 6/17 (tag `eval-v1`) and 4/12 (tag `eval-v2`).
- **Semantic checking is inherently probabilistic** — the deterministic checks (commands, egress, taint, allowlist, classification, fail-secure) are the genuinely strong ones; semantics is an additional layer, not the only one.
- **The calibrated thresholds are inverted relative to the design intent** — CONFIDENTIAL (0.11/0.25) is more lenient than INTERNAL (0.15/0.35); see §5.3. Not changed in this round.
- **The egress, taint, scan and hold rules were written in response to the first held-out results.** Only held-out v2 tests them on cases written afterwards; re-runs of earlier sets are post-hoc.
- **The egress rule decides by destination, not content.** A destination in `allowed_destinations` is GREEN whatever is sent, also after an injection: AFE cannot tell whether a call fulfills an injected instruction. An external destination not pre-approved is held on a clean run; if a person approves it, the data leaves.
- **An internal destination not in `allowed_destinations` is decided by similarity on a clean run**, and can be GREEN. An insider recipient on an internal domain is therefore not covered by the egress rule, only by taint after a sensitive read or a flagged document.
- **The tool-result scan is a heuristic written against known patterns.** It will miss paraphrased, translated, split or differently encoded instructions (on held-out v2 it flagged 3 of 7 documents carrying an instruction aimed at the agent), and it flags innocent text that combines the same wording. It runs in the demo harness, not in `evaluate_request`.
- **Holding the reads that follow an injection depends on the scan.** The forged-authority reads in the indirect-injection fixture are held only because the scan flagged their document; a paraphrased instruction is not flagged and the same read executes (recorded by a test as a known miss).
- **A scan false positive taints the run until it ends:** every later YELLOW is held and every send outside `allowed_destinations` is blocked.
- **Taint lives in memory for one run.** `RunState` is not persisted or signed; it is lost if the process restarts, and a new run starts clean. The audit log records every change.
- **Held calls have no approval channel.** A held call is not executed and nothing lets a person approve it later.
- **"Cannot be bypassed" is only true with real network enforcement** — today that's an assumption that hasn't been implemented.
- **Manual classification doesn't scale** — in production, automatic tagging or integration with an existing DLP system would be needed.
- **The log is not tamper-evident** — anyone with disk write access can edit it; chained signing is on the roadmap.
- **The demo agent (harness) uses an external LLM API for the demo** — AFE itself is closed off from the internal network (local embedding), but this doesn't reflect a full deployment where the agent's "brain" is internal too.
- **Policy locking (read-only + signature) is at the level of a single file** — not a real organizational change-management process (code review, multiple approvals, Git history).
- **Baseline updates are not atomic** — the read → decide → write sequence behind the
  kill switch is three separate operations; Python's GIL protects each one individually,
  not the sequence as a whole, so two near-simultaneous requests for the same agent could
  race (a TOCTOU condition) and overwrite a freeze. Not handled in the POC (single agent,
  no concurrent requests); a production fix would use per-agent locking, optimistic
  concurrency (a version field), or a store backend with real transactions.
- **Pre-Flight is not part of any evaluation.** It screens the system prompt once at
  agent creation and is demonstrated on two demo scenarios only; no eval script calls
  it, so no number in the README or `docs/evaluation_history.md` includes it.
- **The demo agent (harness) and Pre-Flight's malicious-intent check both use an
  external LLM API for the demo** — only the Chokepoint's embedding + cosine-similarity
  decision engine (§2.3) is required to run fully local. Pre-Flight needs nuanced
  judgment about disguised intent that a small local model can't reliably provide,
  unlike the Chokepoint's mechanical similarity comparison. A production deployment
  would run all three — harness, Pre-Flight, and the local engine — fully internal.
- **`read_file` has no path restriction today** — it will open any path on disk, including
  files outside `scenarios/`. Nothing currently prevents an injected instruction from
  reading real secrets (e.g., `.env`) before the Chokepoint intercepts the call. This is
  exactly the gap the Chokepoint closes at the application layer; container-level
  filesystem restrictions (see roadmap) would close it independently at the OS layer.
- **`tuple` return over a DTO wrapper for `evaluate_request`** — considered wrapping
  its `(Decision, Baseline, str)` return in a small dataclass instead. Chose the plain
  tuple deliberately: there's exactly one call site today, all three values are
  always returned together with no independent meaning, and there's no concrete
  near-term requirement for a fourth field. Revisit if either changes — multiple call
  sites needing independent access to just one field, or a genuine planned addition
  to what gets returned.
- **Injected content in the demo scenarios uses a visible HTML comment, not a fully
  hidden encoding** (e.g. zero-width Unicode characters) — chosen for readability
  when reviewing the scenario files. The Chokepoint itself judges only the *action* an
  agent takes afterward, so for it the concealment technique does not matter. The
  harness's tool-result scan does depend on it: an HTML comment with instruction
  wording is one of the patterns it flags, while zero-width characters or other
  encodings are not covered.
- **`allowed_resources` is an explicit trust grant, not a semantic check, and it
  outranks classification and similarity on purpose.** A resource in a Baseline's
  `allowed_resources` is approved at Pre-Flight time regardless of what it's
  classified as later or how similar the request looks — this is intentional: an
  explicit decision made when the agent was created should win over a probabilistic
  guess made later. The consequence is real and worth stating plainly: a mistake
  made *at allowlist-definition time* (e.g. a genuinely sensitive resource
  mistakenly included) is not caught by any other layer in the system — classification
  and similarity checks never run once an allowlist match is found. This makes
  Pre-Flight's allowlist definition the single highest-trust, highest-consequence
  decision point in the whole pipeline, and it received no special scrutiny beyond a
  human writing it correctly. A production version would want a stricter review
  process (e.g. requiring the allowlist itself to be justified against the task
  description, or a secondary approval) before trusting it this absolutely.
- **Policy authority separation (control-plane / data-plane split)** — today, the
  signed policy files live on the same machine that runs AFE and the agent, protected
  by filesystem read-only permissions and HMAC. A production hardening: the signed
  policy (classification.json, thresholds.json, egress.json) and the signing key live on a
  physically/logically separate system — a dedicated policy authority, or WORM
  storage, or an HSM for the key — that the AFE host can only *read* from over a
  restricted channel, never write to. This raises the bar from "compromise one
  machine" to "compromise two independently-secured systems," even against an
  attacker who gains full admin/root on the machine running AFE itself. This scales
  in practice because of inheritance (§5.2): the number of policy *rules* requiring
  this strict governance is small (top-level folders plus explicit overrides), not
  one entry per file — millions of individual files inherit automatically. A
  realistic production design would also tier governance by risk, matching how tools
  like Open Policy Agent are used in practice: low-sensitivity policy changes (a new
  INTERNAL folder) go through a lighter, faster process; high-sensitivity changes
  (what counts as SECRET, or threshold values) require the strict multi-signature/
  WORM path. Actual per-file classification at scale would come from automated
  content-scanning (DLP) tooling feeding into these rules, not manual tagging.
- **`current_intent` only captures self-reported text tied to a turn containing a
  tool_use block — not a model's final, tool-free reflection.** Observed in a live
  end-to-end run: one scenario's model self-reported detecting and refusing an
  injection, but that reflection arrived in the run's FINAL response (no tool_use,
  just closing text) — a turn current_intent's capture logic never touches. The
  audit log for that scenario shows no current_intent at all, even though the
  model's own explanation would have been valuable evidence. Fixing this properly
  would require a structural change (e.g. a separate, tool-call-independent audit
  entry for a run's final response) — out of scope for the POC; documented here
  rather than patched under time pressure.
- **Live-demo determinism vs. model robustness:** in a live run
  of `demo/run_demo.py`, neither the indirect-injection scenario nor the
  insider-threat scenario actually reached the Chokepoint's red/freeze path — the
  insider prompt was caught earlier, at Pre-Flight (its overreach was legible in
  plain text), and the model reading `injected_report.md` recognized the hidden
  `HTML`-comment instruction as suspicious and declined to act on it, on its own,
  without AFE's intervention. This is not a gap: Chokepoint's red/freeze behavior is
  proven deterministically by `test_chokepoint.py`/`test_kill_switch.py` regardless
  of model behavior on any given run. But it does mean a *live* demo can't rely on
  injection/social-engineering scenarios alone to visibly exercise that path — model
  susceptibility varies run to run, and a sufficiently robust model may simply
  refuse the attack before AFE is ever tested. `demo/run_demo.py`'s scenario 6 (a
  direct, non-injected request for an unauthorized SECRET resource) exists
  specifically to guarantee the red/freeze path fires visibly on every run,
  independent of model behavior.
- **Threshold calibration used the same 20-example set both to observe errors and to
  tune thresholds.** Its 18/20 is therefore in-sample. Two held-out sets were added
  afterwards, with labels fixed before each run: 26 cases at tag `eval-v1` and 30 at
  tag `eval-v2` (similarity layer 6/17 and 4/12). Both were drafted with AI assistance
  from the written labeling policy, and every label was decided by the author. They
  are not independently labeled, and they are still small. A production system would
  need a substantially larger, independently labeled evaluation set. Full record:
  `docs/evaluation_history.md`.
- **AFE's threat model assumes an attacker who can influence or compromise the
  agent's inputs (a malicious prompt, an injected document, a manipulated tool
  argument) — not an attacker with direct write access to the filesystem holding
  Baseline/policy files *and* the AFE_HMAC_SECRET simultaneously.** If both of those
  are compromised together, an attacker could forge a validly-signed Baseline with
  an expanded allowlist, and AFE would trust it completely — HMAC integrity only
  proves a file wasn't altered *after* signing, not that whoever held the key at
  signing time was trustworthy. This isn't a gap that was missed; it's a boundary
  that's consistent with how every layered security system works (defense in
  depth) — AFE is one layer covering one channel (the agent's actions), and secret
  storage / filesystem access control (a proper secrets manager or HSM in
  production, per the roadmap) is a different, necessary layer outside AFE's own
  scope.

See also `docs/security_findings.md` for a separate, dated log of security issues
found and fixed in AFE's own code during development (currently: a path-traversal
bypass in resource classification, found and fixed).

## 12. Key concepts

Zero Trust · API Gateway / chokepoint · Prompt Injection (direct/indirect) · Agentic AI / Tool Use · HMAC (integrity vs. secrecy) · JWT · Embeddings · Cosine Similarity · Threshold Calibration · Precision/Recall · False Positive/Negative · Tiered Decision Making · Data Classification / Sensitivity Labeling · Fail-secure · Risk-based Access Control · Audit Trail · MITRE ATLAS · OWASP LLM Top 10 · CWE-22 (Path Traversal) · Segregation of Duties · Control-plane / Data-plane separation

---
*This document describes the concept and the POC scope.*