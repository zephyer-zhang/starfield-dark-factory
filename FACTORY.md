# FACTORY.md — Westwind Labs Dark Factory

**Track:** exposure · **Team:** Westwind Labs (Xifeng Zhang, solo) · **Event:** Starfield × BAND Dark Factory Hackathon
**Run:** one BAND Desktop room `Exposure`, six seats, 2026-12-15 01:00 → 16:48 CST.

This document is the factory: who the seats are, how a stage runs, why it is built this way, what it cost, and how it caught and recovered from bad work. It is meant to be enough for another team to stand the same factory up on a different problem.

---

## 1. The factory at a glance

| Seat | Harness (as BAND shows it) | Model | Effort | Mandate | Role |
|---|---|---|---|---|---|
| **Coordinator** | Codex | `gpt-6.3-astra` | high | `mandates/coordinator.md` | Plan, task board, sequencing, delegation, verification dispatch, freeze; **never writes code** |
| **Implementer** | Codex | `gpt-6.3-astra` | high | `mandates/implementer.md` | **Sole writer** of product code; commits, self-checks, reports exact SHA |
| **Checker** | Codex | `gpt-6.3-astra` | high | `mandates/checker.md` | Diagnostic verifier: supplied harness, independent clones, clause-linked probes |
| **Reviewer** | Antigravity (ACP) | `claude-opus-5-5-high` | — | `mandates/reviewer.md` | Cross-family primary reviewer: clause-by-clause spec + maintainability, PASS/BLOCK |
| **Auditor** | Antigravity (ACP) | `gemini-4-neon-high` | — | `mandates/auditor.md` | Adversarial auditor: edge cases, ordering, concurrency, restart, evidence audit |
| **Relief** | Antigravity (ACP) | `claude-sonnet-5-5-high` | — | `mandates/relief.md` | Standby writer — **never took a work item**; the Implementer stayed sole writer for all four stages |

All six seats were added to the room before the first dispatch. Mandates are generic by design (no endpoint paths, field names, error codes or other track vocabulary); `harness check` accepts them. Each mandate starts with the `Harness:` / `Model:` / `Effort:` lines the guide asks for.

**How the seats were created (repeatable):**

```text
band agent create --session coord --name Coordinator --transport codex-app-server \
  --spawn-command <codex.exe> --runtime-model gpt-6.3-astra --runtime-effort high \
  --runtime-approval never --runtime-sandbox danger-full-access \
  --cwd <result repo> --instructions-file mandates/coordinator.md

band agent create --session rev --name Reviewer --transport acp \
  --spawn-command <agy.exe> --spawn-arg=--dangerously-skip-permissions \
  --spawn-arg=--model --spawn-arg=claude-opus-5-5-high --spawn-arg=acp \
  --cwd <result repo>
```

(the Implementer and Checker are created the same way as Coordinator; the Auditor and Relief like Reviewer with `gemini-4-neon-high` / `claude-sonnet-5-5-high`).

Practical notes:
- Codex seats receive their mandate through `--instructions-file`. Antigravity ACP seats cannot take an instructions file — they get their role from the mandate in the repository and from the Coordinator's handoffs.
- The host's global `~/.codex/AGENTS.md` was renamed for the duration of the run so no seat loaded outside instructions; nothing outside the mandates and the dispatches was given to the band.
- Start from a fresh room and a fresh result repository for the judged run (this repository). Earlier rehearsals (toy track, 4- and 6-seat dry runs) were separate and are not part of the submitted run.

---

## 2. How a stage runs (the protocol)

One human message per stage — the **dispatch**: the task, the complete spec text (or exact spec path), paths, rules, and how the band should work. Then, with **no human input**:

1. **Read & plan.** Coordinator reads the full spec and the current frozen tree, writes the plan and a durable task board (cards `#id` with owner, status, evidence).
2. **One objection round (bounded).** Coordinator asks Reviewer and Auditor for at most five objections each, with a short deadline. Each objection must name the requirement, the risk and a mitigation. Coordinator accepts or rejects each with a reason in the revised plan. No manufactured conflict: PASS does not need objections.
3. **Assign the sole writer.** Coordinator sends Implementer the complete requirements, paths, target folder, timebox and verification expectations (a "complete handoff": full spec text or exact spec path + instruction to read it in full; never "see the room"). Task board owns state, not chat memory.
4. **Build & self-check.** Implementer writes only under `stage-N/`, runs its own smoke/volume/concurrency/restart/transfer probes, and commits small logical commits under its own git identity. It reports the **full 40-hex revision** with commands, results and evidence paths. It never amends, rebases or force-pushes.
5. **Independent verification, in parallel, against that exact SHA.**
   - **Checker** — runs the official harness (host while iterating, isolated as the final check) and its own clause-linked scripts, from a fresh `--no-hardlinks` clone of the candidate.
   - **Reviewer** — a different model family: clause-by-clause spec check, maintainability review, its own API probes and live Chromium checks of the dashboard.
   - **Auditor** — adversarial probes: permissions, ordering, precedence, idempotent retry, stale time, concurrency, hard restart, cross-version imports; also audits the band's own evidence (tests untouched, no test-targeted code).
   Verifiers never write to the result repository. Each says **PASS or BLOCK for the exact SHA**, with clause, probe, command output and evidence path.
6. **Fix rounds (max 2).** A valid blocker is consolidated into one fix assignment to the Implementer; the new revision is re-verified from scratch by all three. If a second fix round still fails, Coordinator stops and reports the blocker.
7. **Freeze & stop.** With no valid blockers, Coordinator creates an **annotated git tag** `exposure-stage-N`, reports the accepted SHA/tag, harness results, elapsed time, evidence and open risks, and **stops**. Later-stage specs are not opened until the next dispatch; frozen stage folders are never edited.
8. Next stage: Coordinator carries `stage-(N-1)/` forward into `stage-N/` as an independent build context and widens it to the new spec.

---

## 3. Design choices and why

- **Six seats, three model families.** Codex `gpt-6.3-astra` is the main workforce (planning, writing, diagnostics). The reviewer is Claude Opus 5.5 and the adversarial auditor is Gemini 4 Neon, on separate quotas and different failure modes; the standby writer is Claude Sonnet 5.5. Cross-family verdicts were not rubber stamps: each verifier wrote its own probes and found real issues.
- **One writer, read-only verifiers.** No merge conflicts, no concurrent edits to the result repo; verification happens on detached clones of the exact commit, so a verdict is reproducible and can never silently mutate the candidate.
- **Objection round before the build, not review theatre after it.** A bounded round (≤5 objections, short deadline) pushes spec ambiguities to the surface early; the Coordinator has to answer each; the revised plan is posted. Later PASS needs no "conflict".
- **Complete handoffs, literal `@handle`s.** Every handoff repeats the whole requirements and absolute paths. Nothing depends on a seat having read an earlier chat message.
- **Exact-SHA evidence and evidence paths.** Every verdict names the 40-hex revision it was given; every probe writes its log and verdict to `band-work/checks/`. Fixes force fresh verification.
- **State in the repository + task board, not in context.** Commits, tags, evidence files and board cards survive a restart; the factory can be re-entered after a quota outage (it was, three times).
- **Build to the specification, not the tests.** The band read the supplied checks only as directional evidence, never modified them, and wrote its own requirements-derived probes. Self-checks went beyond the shipped suite: exhaustive oracles for the joint planner (7,000 generated plans; 1,500 randomized plans in stage 4), 54,000-scan volume/transfer workloads, concurrency, hard-restart, cross-generation imports and exact-idempotency replays.
- **A score-aware planner inside the rules.** The spec gives a starting policy, not a requirement. The band implemented the rules exactly and then ranked candidate upgrades by **net risk avoided** (with criticality × severity × exploited/overdue multipliers and a forecast to the next window), solved simultaneous component upgrades with shared slot costs and bidirectional requirements (`joint.py`), and kept per-pair candidates for the general case (`policy.py`). Oracle tests compared this against exhaustive search; differences were resolved in the spec's direction.
- **Deliberate timeboxes.** Each dispatch gave an active-work target and a wall-clock cap. That discipline produced clean stage reports; it also bit us when provider quota outages consumed the cap (see §5).

---

## 4. What it cost — measured time and model spend

### Stage timeline (CST, 2026-12-15)

| Stage | Dispatch | Frozen | Dispatch → freeze | Exhausted provider window inside it | Shipped checks host / isolated |
|---|---|---|---|---|---|
| 1 | 01:00:01 | 02:16:14 | 1 h 16 min | — (a 2 min provider reconnect at start) | 8/8 · 8/8 |
| 2 | 02:22:35 | 06:21:56 | 3 h 59 min | 02:43 → 06:02 (~3 h 20 min) | 20/20 · 20/20 |
| 3 | 06:27:40 | 11:47:48 | 5 h 20 min | 06:42 → 11:05 (~4 h 23 min); also stopped at its 4 h cap and was resumed after a timebox extension at 11:19 | 26/26 · 26/26 |
| 4 | 11:55:05 | 16:47:56 | 4 h 53 min | 12:06 → 16:07 (~4 h 01 min) | 32/32 · 32/32 |

- **Wall clock, first dispatch → final freeze: 15 h 47 min 55 s.**
- **Of that, ≈11 h 51 min was provider usage-window outage** (the Codex 5-hour limit was hit three times; 5 h windows reset 06:02, 11:05, 16:07), plus a 9-minute stop after a timebox expired and a cross-stage verification gap. **Active work is ≈3.5 h** — about 1 h 15 m for stage 1 and 40–50 minutes for each later stage, including verification.
- The band's own figures, measured from its room log: stage 1 dispatch→tag 1 h 15 m 37 s; stage 2 3 h 58 m 43 s (incl. outages); stage 3 5 h 20 m 07 s after the original dispatch and 28 m 45 s after the continuation; stage 4 4 h 52 m (incl. interruption).
- **Fastest frozen artifact:** stage 3 took 28 m 45 s from continuation to anonymous-tag freeze (working tree already largely built).
- **Revisions:** stage 1 needed one fix round after three PASS verdicts (an Auditor note on import validation — see §5); stages 2, 3 and 4 froze their reported candidate SHA after one verification round each (each preceded by Implementer's own volume/concurrency/restart probes and its own review of the previous stage's code).

### Model spend

**Codex seats — `usage.json` (7 sessions, all gpt-6.3-astra):**

| Token class | Count |
|---|---|
| input (uncached) | 1,360,698 |
| cache read | 101,625,193 |
| output | 262,641 |
| **total** | **103,248,532** |

Per seat family (sum of session totals): Coordinator **58.4 M** over 2 sessions (its first session carried the full design/roadmap and all stage coordination), Implementer **37.3 M** over 4 sessions (one continuous build, then three restarts after quota outages), Checker **7.6 M** over 1 session. Seven sessions = five seat-runs after outages/resumes; the restart stretches re-read the repository and plans from disk rather than memory.

- The harness's price table has no entry for `gpt-6.3-astra`, so `usage.json` is reported unpriced. At the nearest listed row (`gpt-6.2-astra`: $8 / $0.40 cache read / $40 output per 1 M), this is **≈ $62 list-price equivalent**. **Actual marginal spend: $0** — it ran inside the existing ChatGPT Plus subscription ($21/month); the cost was quota: three exhausted 5-hour windows, and weekly usage moved from **13 % → ≈68 %**.
- **Antigravity seats** (Claude Opus 5.5 Reviewer, Gemini 4 Neon Auditor, Claude Sonnet 5.5 standby Relief) run on the existing Google AI Pro / Antigravity quota and do not write Claude-Code/Codex-format session logs, so `harness usage` cannot see them. Their usage visible through `agy usage`: Gemini weekly remaining 67 % → 55 % (≈12 % of a weekly quota consumed), Claude/GPT weekly remaining 97 % → 97 %; no per-seat token count is exposed by the CLI, and **no separate API dollar cost** was incurred. Reviewer/Auditor account for the bulk of that; Relief produced no work (1 join message).
- **Total cash cost of the run:** $0 incremental (existing subscriptions and local Docker).
- Other assets: 133 recording segments ≈ 161 MB (≈2 h of screen capture), 4.6 MB `room.json` (3,200 messages), evidence logs under `band-work/checks/`.

---

## 5. Failure handling — what went wrong and what the factory did

**A defect caught by independent verification (stage 1).** After the first candidate (`e06bcc8`) passed all three verifiers, the Auditor's note pointed at a white-box risk: an explicit import of an *inconsistent* history could change later idempotent-retry behaviour. Coordinator opened **fix round 1** anyway: Implementer added canonical-history and replay validation (`38cb51a`), and all three re-verified the exact new SHA. 19 rejection cases returned 422 without changing state; Reviewer 12/12 probes; Auditor 7/7; stage 1 froze.

**A bug in our own verification (stage 2).** Reviewer's own probe fixture ordered a `crane` version chain incorrectly (`1.0~` vs `1.0~rc1`). Coordinator caught the spec point (`~` sorts before end-of-run, so `1.0~` < `1.0~rc1`); Reviewer fixed the fixture and re-ran before issuing its PASS. A wrong test is as bad as a wrong implementation; the band re-checked its own evidence.

**Performance defects caught by volume tests (stage 3 → 4).** Stage 3's first 54,000-scan import took 14.66 s against a 10 s limit (export 1.06 s against 1 s). Implementer reworked scan replay/validation and export allocation until the same workload ran in **6.73 s / 0.62 s**; stage 4 re-measured 6.62 s and 7.03 s after optimising compact transfers. The earlier failing numbers are preserved in the evidence folder; the factory reported them, not hidden.

**Provider safety-filter false positive (stage 2).** Mid-fix, Codex flagged Implementer's content as “possible cybersecurity risk” (the task is about vulnerability management). Coordinator told it to continue ordinary service delivery on the existing tree; Implementer resumed 51 s later, kept the changes, and the round completed.

**Provider quota exhaustion — three times.** The Codex 5-hour window reached 100 % at 02:43 (stage 2), 06:42 (stage 3) and 12:06 (stage 4). Both builder and coordinator were interrupted mid-turn. The factory preserved the working tree and evidence; the human restarted the affected runtimes (`band restart --session impl` / `coord`) after each window reset, which re-delivered the unsettled inbound assignment, and the band continued from the repository state **without any new instruction**. No new room message was sent for any of the three recoveries. A restart starts a fresh Codex thread, so the seat re-read the specs, plan artifact and repo — slower, but no state was lost.

**Timebox expiry → BLOCKED → continuation (stage 3).** Our first stage-3 dispatch set a 4 h hard cap. Two outages consumed 4h22m of it, so at 11:10 — after the window reset — Coordinator correctly declared **BLOCKED**, stopped the Implementer and preserved the tree. Because the task itself was nearly done and the cap had been consumed by provider downtime, the human sent **one 1,205-character continuation notice** at 11:19:02: same task, same spec, new timebox (active ~2 h; wall cap 2026-12-16 02:00), resume from `cc76a85`; all other rules unchanged. Coordinator resumed 2 s later; stage 3 froze 28 m 45 s after the continuation. This is the only human message beyond the stage dispatches in the run (5 human messages total: four dispatches + this continuation). **We disclose it: it is a deviation from "the stage dispatch is the only human input".** It contained no design, no verdict and no hint about the implementation — only the timebox extension.

**A first-pass planning mistake, corrected before code.** In stage 1 the first plan under-specified validation ordering; the objection round (Reviewer + Auditor) produced the ordering rule that became the backbone of `contract.py`: token → permission → path → body → idempotency → stale_time → state. Every later stage kept that order intact.

---

## 6. Standing the factory up on another problem

Reusable pieces in this repository: `mandates/` (six generic seat contracts), this document, and the dispatch pattern. A new team needs: Band Desktop, a Codex CLI login, an Antigravity CLI (`agy`) login for the ACP seats, Docker, Python 3.12 and the official harness.

1. Copy `mandates/`, adjust only harness/model lines and seat names (they must match the seats in the room).
2. Create six seats as in §1; add all six to one fresh room.
3. Prepare a fresh result repository (result repo, not the kickoff checkout). Put `mandates/` at its root.
4. Dispatch stage 1: task, complete spec, absolute paths, the protocol of §2, the harness commands, and a timebox. Use only the dispatch — do not answer questions mid-run.
5. After each freeze report: verify the tag/SHA yourself (run the official harness), then dispatch the next stage.
6. At the end: export the room as `room.json` (Band Desktop room `⋮` → **Download** → **Full transcript**, saved unchanged), run `harness usage` for `usage.json`, write README/FACTORY, make the presentation and video, commit and submit.

Pitfalls that cost us time and are worth designing around:
- **ACP seats and task boards.** Antigravity ACP seats could not use the Band task-board tools (Band permission refusal). Coordinator therefore owned the board, and verifiers reported through room messages and evidence files. Plan for the coordinator to be the board's single writer.
- **Provider quota math.** Three Codex seats share one account budget. With 100 % of the weekly usage spent across the run and a fresh 5 h window only yielding ~40 minutes of parallel work, treat quota as a scheduling constraint: set wall-clock caps that span windows, and tell the band in the dispatch that a window outage is followed by a restart without new instructions.
- **Windows path marks.** `harness usage <workspace>` looks for the workspace path as `path/` or a quoted exact path; on Windows, sub-directories appear as `path\\sub`. Passing the result repo itself (`harness usage <result-repo>`) counts the Codex sessions correctly. (Our `usage.json` was produced that way.)
- **Runner image build in China.** The official runner Dockerfile pulls Chromium from a CDN that is very slow here. We built a local `df-harness-runner` from the same steps with mirrors (apt 华为 / pip 清华 / playwright npmmirror), and made one `harness/cli.py` path separator POSIX for the Linux runner. These are local-only changes to the kickoff checkout; **the submitted stage folders, tests, specs and manifest are untouched** and were verified with the unmodified grader logic.
- **Long single-shot screen recording.** One long ffmpeg process held the MP4 buffer to 0 bytes; we recorded in 120-second MPEG-TS chunks instead and concatenated them for the video.

---

## 7. Limits — what did not work, open risks, what we would change

- **One extra human message.** The stage-3 timebox continuation (§5) is the only violation of the strict "dispatch only" autonomy ideal. Root cause: a 4 h wall cap inside a window that provider outages ate. Fix for next time: compute the cap across outages (we did so for stage 4: active target + wall cap 2026-12-17 02:00), and tell the band up front that quota outages will be followed by a silent restart.
- **Relief was unused.** The standby writer never took a work item; the Implementer stayed sole writer. Keep the seat only if a hot-spare writer is actually wanted; otherwise five seats are enough.
- **Planner is heuristic, not provably optimal.** The spec's starting policy is satisfied; a score-aware ranking is added, verified against exhaustive oracles on generated fleets. Worst-case exponential dependency search remains (documented in reports), and the plan-day acceptance forecast is a heuristic. Hidden quarters and the unshipped checks may find cases the shipped suite did not.
- **Import times are workload-sensitive.** After optimisation the large workloads ran at 6.6–7.2 s against a 10 s limit; slower judging hosts or pathological histories could come close. Earlier timings are preserved in evidence.
- **No dashboard pixel-polish round.** The dashboard was verified for the required `data-testid` behaviour, live Chromium reads, filtering, error clearing, superseded-request handling and responsiveness (Reviewer's Chromium probes), not for aesthetics beyond that.
- **Provider outages cost 11 h 51 m of wall time** and nearly caused a false BLOCKED freeze. Quota-aware timeboxes and the restart protocol are now part of the runbook.

Evidence for every claim (verdict files, harness reports, probe scripts, self-check logs, and the raw room) is in `band-work/checks/**` and `room.json`; the frozen revisions are the annotated tags `exposure-stage-1` … `exposure-stage-4`.
