# Exposure · Stage 2

Build and start from this directory.

```sh
docker build -t exposure-stage-2 . && docker run -d --name exposure-stage-2 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-2
```

Check readiness with `curl http://127.0.0.1:8080/health`. The service listens on all
container interfaces at `PORT`. Python 3.12, SQLite and all dashboard assets are in
the image. Building with `--network none --pull=false` works with a local
`python:3.12-slim` base. No outbound connections are needed at runtime.

## Fleet access

Start with `POST /_test/reset` or send a Stage 1 or Stage 2 export document to
`POST /_test/import`. The test endpoints are unauthenticated and exports include
tokens, so keep them private. To migrate a running Stage 1 instance on local
port 8081, pause its writers, then run

```sh
curl -fsS http://127.0.0.1:8081/_test/export | curl -fsS -H "Content-Type: application/json" --data-binary @- http://127.0.0.1:8080/_test/import
```

Open [the dashboard](http://127.0.0.1:8080/dashboard) with the ops token from
the reset. The five metrics cover the entire fleet. The table shows the first
50 open exposures matching the ecosystem filter. Refresh reloads both views.
The page holds the token only in memory. Editing it hides the previous fleet.

## Persistence and migration

Restart the same container with `docker restart exposure-stage-2`. For persistence
across container replacement, add `-v exposure-data:/data -e EXPOSURE_DB=/data/exposure.sqlite3`
to the run options. Use one serving process per database.

The server serializes ordinary operations through the commit of an append-only
SQLite journal in `/app/exposure.sqlite3`. WAL and full synchronization protect
acknowledged writes across a hard stop. The reset seed and compressed command
records reconstruct inventory, exposure openings, yanks, freezes, token history,
plans and retry outcomes. New records identify the role and team independently
of the token. Stage 1 records retain their original request and response bytes,
including refusals, and inherit the unique caller of the original route.
New reads treat their packages as plain.

Export includes a format version and SHA-256 checksum over the ordered records.
Import validates the seed and canonical requests, replays decisions in order
and verifies the original statuses and response byte digests. A temporary
second process decodes batches of large histories. Only a complete candidate
replaces the journal, in one transaction. These checks verify consistency
without authenticating the sender.

## Plan selection

Version keys follow each ecosystem's order while wire records retain the
submitted text. For eligible deployments, score newer installable versions by
net risk avoided until the next available window, looking ahead at most seven
days. Retained exposures keep their deadlines. New exposures count against the
gain. A later target affected by a subset of an earlier target's advisories can
replace it for every deployment.

A plain upgrade costs one slot. Each other target combines eligible deployments
in one slot. The planner ranks marginal gains, removing already assigned pairs
before choosing overlapping groups. For a shared release that resolves every
advisory, a lower bound can guarantee selection without calculating each
overdue surcharge. Remaining capacity goes to closing upgrades even when the
gain is zero or negative. This greedy forecast cannot anticipate future scans,
releases or exploitation. Only scans change what runs.
