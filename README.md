# Westwind Labs — Dark Factory 2026（track: exposure）

Team: **Westwind Labs** — Xifeng Zhang (@xifeng), solo.
Event: Starfield × BAND **Dark Factory Hackathon** — kickoff 2026-12-15 01:00 CST, submissions close 2026-12-22 01:00 CST.

This repository is the submission of a six-seat BAND Desktop software factory. The factory built **Exposure** — an HTTP backend that tracks which software a fleet runs, which security advisories it is exposed to, and what to patch each day — one stage at a time, with independent verification of every frozen stage.

## Read in this order

1. **[FACTORY.md](FACTORY.md)** — the factory: seats, mandates, how a stage runs, design choices, measured time and model spend, failure handling, limits.
2. **`mandates/`** — one generic mandate per seat (six seats), each stating the seat's harness, model and role.
3. **`room.json`** — the full BAND room download for the run that produced this repository (3,200 messages; five human messages).
4. **`usage.json`** — tokens the Codex seats used, per model (7 sessions, `gpt-6.3-astra`).
5. **`stage-1/` … `stage-4/`** — the service, one complete buildable folder per stage; each has its own `Dockerfile`, `RUN.md` and source. `stage-4/` is the highest.

## Stage results

| Stage | Tag | Commit | What it adds | Shipped checks (host / isolated) |
|---|---|---|---|---|
| 1 | `exposure-stage-1` | `38cb51a` | Core Exposure API: teams/tokens, releases, advisories, scans, exposures, plans, summary, idempotent retries, export/import | 8/8 · 8/8 |
| 2 | `exposure-stage-2` | `2bfd6de` | Ecosystems (plain / wren / heron / crane version orders), shared slot accounting, yanks, freezes, dashboard UI, stage-1 import | 20/20 · 20/20 |
| 3 | `exposure-stage-3` | `c0b0d8d` | Release `requires`, `via` top-level packages, joint upgrades under rule 3/4, `as_of` historical reads, stage-2 import | 26/26 · 26/26 |
| 4 | `exposure-stage-4` | `94b7b4a` | Amendments and withdrawals, late-found exploits (`since`), exposures over time, late scans, `known` reads, accepted risk, failed upgrades, stage-3 import | 32/32 · 32/32 |

Each folder is cumulative: `stage-N/` is `stage-(N-1)/` carried forward and widened to the next spec. Earlier folders are left as frozen. All four stages were additionally checked by the three independent verifiers (Checker / Reviewer / Auditor) on independent clones, and by the team's own volume, concurrency, restart, transfer and oracle probes.

## Build and check

Each `stage-N/` is a standalone service. Follow its `RUN.md`. In short:

```sh
cd stage-4
docker build -t exposure-s4 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-s4
curl http://127.0.0.1:8080/health
```

With the official kickoff checkout (`starfield-buildathon-2026/`, separate from this repository):

```sh
python -m harness run --track exposure --repo <this repository> --stage 4 --mode isolated --out <new folder>
python -m harness check <this repository> --track exposure
python -m harness usage <this repository> --out <this repository>/usage.json
```

- `harness check` validates the layout, mandates, the room download, and credential hygiene.
- `harness run --mode isolated` builds each stage in a clean container with no runtime outbound network (and compares against the earlier stages as upgrade sources). The `stage-4/` folder passes the shipped checks for stages 1–4: `highest contiguous stage: 4`, `claimed stage: 4`.
- `usage.json` was produced with the result repository as the workspace argument (see FACTORY.md §6 for the Windows path-matching note).

**Note on the local harness copy.** The kickoff checkout on the build machine (Windows, China) was adapted in two local-only ways so the official harness could run: the harness runner image Dockerfile was pointed at reachable package mirrors, and one path separator in `harness/cli.py` was made POSIX for the Linux runner. The `stage-N/` folders, the tests, the specs and the release manifest were never modified; the official grader logic was used unchanged.

## Presentation and video

- Presentation: **[PRESENTATION.pdf](PRESENTATION.pdf)** (11 slides)
- Demo video: **[Westwind Labs — Dark Factory 2026 — Exposure](https://youtu.be/ofscR0ulZEM)** — unlisted, 4 min 23 s. A local copy is in this repository: [DEMO.mp4](DEMO.mp4). It uses footage of the judged BAND Desktop room (a dispatch, a handoff between seats, verification, the four frozen stages) with narration.
- Event submission: submitted via the Starfield Labs event hub form.

## A note on the run

One room (`Exposure`), six seats: Coordinator, Implementer, Checker, Reviewer, Auditor, Relief. The only human inputs were the four stage dispatches and **one short timebox-extension notice** after provider quota outages; no design, verdict or hint was given. The factory froze four annotated stage tags; every freeze was independently re-verified by the team lead with the official isolated harness. See **[FACTORY.md](FACTORY.md)** for the full story and the disclosure of that extra message.
