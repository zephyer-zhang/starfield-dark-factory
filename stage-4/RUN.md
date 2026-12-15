# Exposure · Stage 4

Build and start from this directory.

```sh
docker build -t exposure-stage-4 . && docker run -d --name exposure-stage-4 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-4
```

Check readiness with `curl http://127.0.0.1:8080/health`. The service listens on all
container interfaces at `PORT`. Python 3.12, SQLite and all dashboard assets are in
the image. Building with `--network none --pull=false` works with a local
`python:3.12-slim` base. No outbound connections are needed at runtime.

## Fleet access

Start with `POST /_test/reset` or send a Stage 1, 2, 3 or 4 export document to
`POST /_test/import`. The test endpoints are unauthenticated and exports include
tokens, so keep them private. To migrate an earlier instance on local
port 8081, pause its writers, then run

```sh
curl -fsS http://127.0.0.1:8081/_test/export | curl -fsS -H "Content-Type: application/json" --data-binary @- http://127.0.0.1:8080/_test/import
```

Open [the dashboard](http://127.0.0.1:8080/dashboard) with the ops token from
the reset. The five metrics cover the entire fleet. The table shows the first
50 open exposures matching the ecosystem filter. Refresh reloads both views.
The page holds the token only in memory. Editing it hides the previous fleet.

## Historical reads

Append `?as_of=7` to `/summary`, `/exposures` or `/deployments/{deployment_id}`
to read the end of day 7. Use the usual bearer token and access rules.
Exposure filters and pagination still apply. The default view includes all
corrections received so far. On summary and exposures use `?as_of=7&known=12`
to reconstruct day 7 from requests received through the end of day 12. The
knowledge day must lie between the requested day and the highest accepted day.
The receipt day of a late scan is the highest accepted day when it arrived.

An imported Stage 2 history sets the lower bound of `as_of` to its highest
accepted day. A Stage 3 transfer sets a separate lower bound on `known` and
new scan days, preserving any inherited Stage 2 bound. A direct Stage 1 transfer
allows reads from day 0. Reset removes both bounds.

## Feed corrections and accepted risk

Use a caller's bearer token and a fresh Idempotency-Key for each new write.

- Feed can POST `{"day":12,"severity":94}` to `/advisories/A1/amendments`.
  Supply severity, replacement ranges or both. Severity changes the deadline
  relative to the original opening. A range change can close or open exposures.
  POST `{"day":14}` to `/advisories/A1/withdrawal` to stop all coverage.
- A flag at `/advisories/A1/exploited` can include `since` from publication
  through the flag day. A historical read with a knowledge day before discovery
  cannot see the flag.
- Scans may arrive up to 14 days late. Within one effective day events follow
  acceptance order. The service corrects that deployment through later scans
  and coverage changes, retaining earlier snapshots for knowledge queries.
  Scan responses show the current deployment, including its latest scan day.
- Ops or the owning team can POST
  `{"day":12,"deployment_id":"d1","advisory_id":"A1","until":20}`
  to `/acceptances` for an open exposure. The maximum covering end day is
  inclusive, including after a reopen. Acceptance suppresses overdue and risk
  while the exposure still contributes to open and exploited counts.

Each release lists its same-ecosystem dependencies in `requires`. A scan
can report broken requirements. For `via`, follow all edges between running
packages, including unsatisfied ones, from each package with no incoming
edges. A cycle with no path from a root has an empty list.

## Persistence and migration

Restart the same container with `docker restart exposure-stage-4`. For persistence
across container replacement, add `-v exposure-v4-data:/data -e EXPOSURE_DB=/data/exposure.sqlite3`
to the run options. Use one serving process per database. Migrate across
versions with the HTTP transfer above.

The server serializes ordinary operations through the commit of an append-only
SQLite journal in `/app/exposure.sqlite3`. WAL and full synchronization protect
acknowledged writes across a hard stop. The reset seed and compressed command
records reconstruct inventory, exposure openings, yanks, freezes, token history,
plans, advisory revisions, acceptances and retry outcomes. New records identify
the role and team independently of the token. Stage 1 through 3 entries keep the original response bytes, including
refusals and plans. Stage 1 entries inherit the caller of the original route,
and new reads treat their packages as plain. Stage 1 and 2 releases have no dependencies.

Export includes a format version and SHA-256 checksum over the ordered records.
Import validates the seed and canonical requests, replays decisions in order
and verifies the original statuses and response byte digests. Scan records encode
each package once when the response echoes the inventory. Superseded scans
retain their complete response. A temporary second process helps validate
large earlier histories. Only a complete candidate
replaces the journal, in one transaction. These checks verify consistency
without authenticating the sender.

## Plan selection

Only scans change what runs. An upgrade that fails leaves the inventory
unchanged, and the next plan can propose it again. Accepted exposures are
excluded from closure goals on the plan day. Their packages can still help
satisfy dependencies. Forecasting uses the plan day's acceptance status
throughout its short horizon. A plan considers unfrozen deployments with an
open window. A plain upgrade costs one slot. Other ecosystems share each
package and target version across deployments. Versions compare by ecosystem
rules and the output uses the published spelling.

Without dependencies the service keeps the previous planner. It forecasts
net risk avoided until the next window, at most seven days ahead, accounting
for retained deadlines and newly opened exposures. With dependencies the
planner first tries a compatible set of newest releases that clears every
eligible exposure that has an available upgrade. Otherwise it ranks closing
opportunities by forecast gain, using aggregate base risk for shared packages with a clean newest
release. Ranking is greedy and does not guarantee minimum quarterly loss.

For each opportunity, the search keeps prior assignments fixed and tries
already paid targets first. It considers every installable closing version
and can change helpers even when they have no open exposures. Both incoming
and outgoing requirements constrain the simultaneous result. Broken edges
between unchanged packages do not block it. Narrowing a neighbor's choices
can force another upgrade, including around a cycle. The search backtracks
when no choice fits the remaining slot budget. It retains zero and negative
gain options to avoid leaving capacity unused. Worst-case search time grows
exponentially with the number of interdependent choices.
