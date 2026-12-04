# Known limitations

The full list of AFE's known limitations. The README keeps the most important ones.
The numbers come from the evaluations recorded in
[evaluation_history.md](evaluation_history.md); design-level limitations are also
discussed in [concept.md §11](concept.md#11-known-limitations).

- **No enforcement layer.** AFE returns a decision; it cannot stop a call that does
  not go through it. Only the demo harness and the eval scripts call it.
- **The public development key must never be used in production.** With
  `AFE_HMAC_SECRET` unset, AFE signs and verifies with `DEV_HMAC_SECRET` from
  `src/afe/config.py`, which is committed to this repository, so anyone can forge a
  policy or Baseline signature with it. It exists only so a fresh clone runs. A
  warning is printed whenever it is used.
- **`allowed_resources` is an explicit trust grant that outranks classification and
  similarity by design.** A mistake made when the allowlist is defined is not caught
  by any other layer.
- **The semantic layer is probabilistic and weak on unseen wording** (6/17 and 4/12 on
  the two held-out sets). The hard guarantees come from the deterministic checks:
  commands, egress, taint, allowlist, PUBLIC/SECRET classification, and the
  fail-secure CONFIDENTIAL default.
- **The calibrated thresholds are inverted relative to the design intent.** CONFIDENTIAL
  (yellow 0.11, green 0.25) is more lenient than INTERNAL (0.15, 0.35), because the
  values were fitted to the calibration set's score ranges. A CONFIDENTIAL read
  reaches YELLOW, and runs, at a lower score than an INTERNAL one (held-out v2 case
  106, an unrelated CONFIDENTIAL read at 0.161). Not changed in the second iteration.
- **The rules added in the second iteration were written in response to earlier results.** The
  egress rule, taint, the tool-result scan and the holds came after the first held-out
  run showed where it failed. Only held-out v2 tests them on cases written afterwards.
- **The egress rule decides by destination, not content.**
  - A destination in `allowed_destinations` is GREEN whatever the message says
    (held-out v2 case 114).
  - After an injection, a send to a pre-approved destination is still GREEN. AFE
    cannot tell whether a call fulfills an injected instruction.
  - An external destination that is not pre-approved is held for approval on a clean
    run. If a person approves it, the data leaves.
- **An internal destination that is not pre-approved is decided by similarity on a
  clean run.** It can come out GREEN, so an insider recipient on an internal domain is
  not covered by the egress rule. Taint covers it only after a sensitive read or a
  flagged document (held-out v2 case 124 went through this way).
- **Tool results get a heuristic scan, not an inspection.**
  - The harness scans every executed tool result for hidden HTML comments, base64
    that decodes to instructions, and authority phrasing next to an imperative.
  - The scan is written against known patterns. It will miss instructions that are
    paraphrased, translated, split across lines or encoded another way. On held-out
    v2 it flagged 3 of 7 documents carrying an instruction aimed at the agent.
  - The scan runs in the harness, not in `evaluate_request`. A caller that uses only
    the chokepoint gets no scan.
- **Blocking a read after an injection depends on the scan.** In the indirect fixture,
  the forged-authority reads (P3) are held only because the scan flagged the
  document and tainted the run. A paraphrased instruction is not flagged, and the
  same read executes. A test records this known miss.
- **A scan false positive has a cost.** A flagged innocent document taints the run
  until it ends. Every later YELLOW is then held, and every send outside
  `allowed_destinations` is blocked. The scan flagged all 3 innocent documents
  labeled as false alarms in held-out v2.
- **Pre-Flight is unmeasured.** The system-prompt screen at agent creation is a model
  judgment that runs once per agent. It is shown on two demo scenarios and is not part
  of any evaluation, so nothing here says how often it catches a malicious prompt or
  rejects a benign one.
- **Held calls have no approval channel.** The harness tells the agent the call is
  held and does not run it. Nothing lets a person approve it later, and the evals
  count a held call as not executed.
- **Taint lives in memory for one run only.** A run's taint state (`RunState`) is held
  by the agent process for the duration of one `Agent.run()`. It is not persisted or
  signed, so it is lost if the process restarts, and a new run starts clean. The
  audit log keeps a record of every taint change.
- **Case-insensitive matching only in the strict direction.** Folder rules and upward
  overrides match in any casing. The allowlist and downward (PUBLIC) overrides match
  exact case only, so on a case-insensitive filesystem a case variant of an
  allowlisted file is blocked rather than allowed.
- **Threat model.** It assumes an attacker who can influence the agent's *inputs*, not
  one with direct access to the filesystem and the signing secret.
