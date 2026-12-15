# Exposure · Stage 3

Build and start from this directory.

```sh
docker build -t exposure-stage-3 . && docker run -d --name exposure-stage-3 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-3
```

Check readiness with `curl http://127.0.0.1:8080/health`. The service listens on all
container interfaces at `PORT`. Python 3.12, SQLite and all dashboard assets are in
the image. Building with `--network none --pull=false` works with a local
`python:3.12-slim` base. No outbound connections are needed at runtime.

## Fleet access

Start with `POST /_test/reset` or send a Stage 1, 2 or 3 export document to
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
Exposure filters and pagination still apply. Each deployment retains one
inventory and exposure snapshot per day on which these records change.
Further changes that day replace the snapshot. Between writes, reads use
the last available inventory and evaluate deadlines and exploitation on
the requested day. A query cannot look beyond the highest accepted day.

After importing Stage 2, the earliest readable day is that export's highest
accepted day. Later writes, restarts and Stage 3 transfers preserve this
boundary. Reset clears it. A direct Stage 1 transfer reconstructs history
from day 0.

Each release lists its same-ecosystem dependencies in `requires`. A scan
can report broken requirements. For `via`, follow all edges between running
packages, including unsatisfied ones, from each package with no incoming
edges. A cycle with no path from a root has an empty list.

## Persistence and migration

Restart the same container with `docker restart exposure-stage-3`. For persistence
across container replacement, add `-v exposure-v3-data:/data -e EXPOSURE_DB=/data/exposure.sqlite3`
to the run options. Use one serving process per database. Migrate across
versions with the HTTP transfer above.

The server serializes ordinary operations through the commit of an append-only
SQLite journal in `/app/exposure.sqlite3`. WAL and full synchronization protect
acknowledged writes across a hard stop. The reset seed and compressed command
records reconstruct inventory, exposure openings, yanks, freezes, token history,
plans and retry outcomes. New records identify the role and team independently
of the token. Stage 1 and 2 entries keep the original response bytes, including
refusals and plans. Stage 1 entries inherit the caller of the original route,
and new reads treat their packages as plain. Earlier releases have no dependencies.

Export includes a format version and SHA-256 checksum over the ordered records.
Import validates the seed and canonical requests, replays decisions in order
and verifies the original statuses and response byte digests. A temporary
second process decodes batches of large histories. Only a complete candidate
replaces the journal, in one transaction. These checks verify consistency
without authenticating the sender.

## Plan selection

Only scans change what runs. A plan considers unfrozen deployments with an
open window. A plain upgrade costs one slot. Other ecosystems share each
package and target version across deployments. Versions compare by ecosystem
rules and the output uses the published spelling.

Without dependencies the service keeps the previous planner. It forecasts
net risk avoided until the next window, at most seven days ahead, accounting
for retained deadlines and newly opened exposures. With dependencies the
planner first tries a compatible set of newest releases that clears every
eligible exposure. Otherwise it ranks closing opportunities by forecast
gain, using aggregate base risk for shared packages with a clean newest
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
