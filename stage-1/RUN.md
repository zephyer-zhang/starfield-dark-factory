# Exposure

From the directory containing this Dockerfile, run

```sh
docker build -t exposure-stage-1 . && docker run -d --name exposure-stage-1 -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-1
```

Check readiness with `curl http://127.0.0.1:8080/health`. The server binds to
all container interfaces at `PORT`. Python 3.12 and its standard library provide
the HTTP server and SQLite. No runtime download, outbound networking, external
database or separately configured worker is required.

The service starts empty. Seed it with `POST /_test/reset` or restore a previous
`GET /_test/export` document using `POST /_test/import`. Keep these test endpoints
private. They require no authentication and exports contain token history.

## Persistence

The serving process serializes requests through the commit of an append-only
SQLite journal in `/app/exposure.sqlite3`. WAL and full synchronization protect
acknowledged writes across a hard stop. Restart the same container with
`docker restart exposure-stage-1`. To keep data across container replacement,
add `-v exposure-data:/data -e EXPOSURE_DB=/data/exposure.sqlite3` to the run
options and use one service process per database.

The journal starts with the reset data. Each completed key adds a compressed
record of the operation, resource ID, key, canonical body, status and original
JSON response. Each writing route corresponds to exactly one logical caller.
Replaying the ordered records reconstructs inventory, exposure openings,
retired tokens, plans and retry results. Export includes a format version and
SHA-256 checksum over the ordered records. Import verifies canonical reset and
request bytes, replays every command in order (including plan decisions), and
matches each original status and JSON response byte for byte. Large histories
use one temporary process for decoding and validation while the server
replays earlier batches. Only a complete candidate replaces the journal, in
a single transaction. This checks consistency without authenticating the sender.

## Plan selection

For each eligible deployment and package, evaluate every newer released
version that closes at least one exposure. Estimate loss through the day
before the deployment's next window, holding current conditions constant.
Count newly introduced exposures against the gain and preserve the deadlines
of retained exposures. Rank the best option per pair by criticality-adjusted
net loss avoided and use all available closing options up to the slot limit,
even when the remaining gain is nonpositive. This is a forecast over the next
maintenance interval. Future releases, exploitation and slot availability are
unknown. Only scans change what runs.
